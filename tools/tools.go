package tools

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/DavidGamba/go-getoptions"
	"github.com/dsnet/try"
	"github.com/samber/lo"
)

const (
	DATE_F              = "2006-01-02 15:04:05"
	DAY_F               = "2006-01-02"
	DAY_H               = 24 * time.Hour
	SEGMENT_TIME_FORMAT = "20060102_15"

	ENV_KEY_FOR_DATACENTER = "WEBO_DC"
	ENV_KEY_FOR_ENV        = "WEBO_ENV"
	DEFAULT_ENV            = "preprod"
	NON_UNIX_GID_OR_UID    = -1
)

// **** Strings **** ->
type Stringificable interface {
	String() string
}

func Jsonize(res any, err error) string {
	if err != nil {
		return string(try.E1(
			json.Marshal(&map[string]string{"error": err.Error()}),
		))
	} else {
		return string(try.E1(json.MarshalIndent(res, "", " ")))
	}
}

func CutStr(s string, nSymbols int) string {
	if len(s) > nSymbols {
		if nSymbols > 3 {
			return s[:nSymbols-3] + "..."
		} else {
			return s[:nSymbols]
		}
	} else {
		return s
	}
}

// <- **** Strings **** ->

// **** FileSystem **** ->
func FileOrDirExists(path string, isDir bool) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("error when running os.Lstat(%q): %s", path, err)
	}

	if info.IsDir() != isDir {
		var expl string
		if isDir {
			expl = "is a file, not directory"
		} else {
			expl = "is a directory, not file"
		}
		return false, fmt.Errorf("%q %s", path, expl)
	}

	return true, nil
}

func FileExists(path string) (bool, error) {
	return FileOrDirExists(path, false)
}

func FileExistsAndNotEmpty(path string) (yn bool, err error) {
	defer try.Handle(&err)

	yn = try.E1(FileOrDirExists(path, false)) && try.E1(os.Lstat(path)).Size() > 0

	return
}

func DirExists(path string) (bool, error) {
	return FileOrDirExists(path, true)
}

func FilterFilesNotExists(maybeFiles ...string) []string {
	return lo.Filter(maybeFiles, func(f string, _ int) bool {
		return try.E1(FileExists(f))
	})
}

func osIdToInt(osId string) (int, error) {
	idNum, err := strconv.Atoi(osId)
	if err != nil {
		return NON_UNIX_GID_OR_UID,
			fmt.Errorf("failed to convert os id %s to decimal: %v; Hint: this function intended to be run only on *nix-like OS-es", osId, err)
	}

	return idNum, nil
}

func userInGroup(usr *user.User, gid int) (yn bool, err error) {
	defer try.Handle(&err)

	usrGid := try.E1(osIdToInt(usr.Gid))
	if usrGid == gid {
		return true, nil
	}

	for _, supGid := range try.E1(usr.GroupIds()) {
		if try.E1(osIdToInt(supGid)) == gid {
			return true, nil
		}
	}

	return
}

type userChecker func(usr *user.User, stat syscall.Stat_t) bool

type permChecker struct {
	checkUserIsSuitable userChecker
	permBitMask         fs.FileMode
}

var permChecks = []permChecker{
	{
		func(usr *user.User, stat syscall.Stat_t) bool {
			return try.E1(osIdToInt(usr.Uid)) == int(stat.Uid)
		},
		fs.FileMode(0700),
	},
	{
		func(usr *user.User, stat syscall.Stat_t) bool {
			return try.E1(userInGroup(usr, int(stat.Gid)))
		},
		fs.FileMode(0070),
	},
	{
		func(*user.User, syscall.Stat_t) bool {
			return true
		},
		fs.FileMode(0007),
	},
}

func CheckDirIsWritable(path string) (err error) {
	// this	code were partiallly copy-pasted and substantially reworked
	// source: https://stackoverflow.com/questions/20026320/how-to-tell-if-folder-exists-and-is-writable

	defer try.Handle(&err)

	info, err := os.Stat(path)
	if err != nil {
		err = fmt.Errorf("path doesn't exist")
		return
	}

	if !info.IsDir() {
		err = fmt.Errorf("path isn't a directory")
		return
	}

	dirPerms := info.Mode().Perm()

	var dirStat syscall.Stat_t
	if err = syscall.Stat(path, &dirStat); err != nil {
		err = fmt.Errorf("unable to get stat for %s: %v", path, err)
		return
	}

	myUser := try.E1(user.Current())
	for _, pch := range permChecks {
		if pch.checkUserIsSuitable(myUser, dirStat) && dirPerms&pch.permBitMask == pch.permBitMask {
			return
		}
	}

	return fmt.Errorf("not enough permissions to write to the specified directory")
}

// <- **** FileSystem ****

// **** ANYs **** ->
func Any2Str(arg any) string {
	return any2strWI(arg, 0)
}

func any2strWI(arg any, _ int) string {
	switch arg := arg.(type) {
	case int:
		return strconv.Itoa(arg)
	case string:
		return arg
	case float32, float64:
		return fmt.Sprintf("%g", arg)
	default:
		if sfa, ok := arg.(Stringificable); ok {
			return sfa.String()
		} else {
			return fmt.Sprintf("%v", arg)
		}
	}
}

func Anys2Strings(args []any) []string {
	return lo.Map(args, any2strWI)
}

// <- **** ANYs ****

// **** TimeAndDate **** ->
type CanRetUnixTime interface {
	Unix() int64
}

var tmdCompMul = []int{3600000, 60000, 1000, 1}
var tmdCompSfx = []string{"h", "m", "s", "ms"}

type TmdSplit []int

func SplitTimeDur(tmd time.Duration) TmdSplit {
	tmdComps := []int{int(tmd.Hours()), int(tmd.Minutes()), int(tmd.Seconds()), int(tmd.Milliseconds())}

	var was, cur int
	tc := make([]int, 4)
	for i, m := range tmdCompMul {
		cur = m * tmdComps[i]
		if i == 0 {
			tc[i] = tmdComps[i]
		} else {
			tc[i] = (cur - was) / m
		}
		was = cur
	}

	return tc
}

func (tmds TmdSplit) String() string {
	var s []string
	for i, tmdc := range tmds {
		if i == 3 && tmdc == 0 {
			break
		}
		s = append(s, fmt.Sprintf("%d%s", tmdc, tmdCompSfx[i]))
	}
	return strings.Join(s, " ")
}

func HoursInDay(timeInDay time.Time) (hours []string) {
	hours = make([]string, 24)
	curTime, _ := time.Parse("2006-01-02", timeInDay.Format(DAY_F))

	for i := 0; i < 24; i++ {
		hours[i] = curTime.Format(DATE_F)
		dayBefore := curTime.Day()

		curTime = curTime.Add(1 * time.Hour)
		if dayBefore < curTime.Day() {
			break
		}
	}

	return hours
}

func PrevInterval(nowTime CanRetUnixTime, interval time.Duration) (prevBegin time.Time, prevEnd time.Time) {
	var tsBase CanRetUnixTime
	if nowTime == nil {
		tsBase = time.Now().UTC()
	} else {
		tsBase = nowTime
	}
	nSeconds := int64(interval.Seconds())
	endBoundUTS := (tsBase.Unix() / nSeconds) * nSeconds
	prevEnd = time.Unix(endBoundUTS, 0).UTC()
	if (nSeconds % 60) == 0 {
		prevEndHM := []int{prevEnd.Hour(), prevEnd.Minute()}
		if (nSeconds % 3600) == 0 {
			prevEndHM[1] = 0
			if (nSeconds % 86400) == 0 {
				prevEndHM[0] = 0
			}
		}
		prevEnd = time.Date(prevEnd.Year(), prevEnd.Month(), prevEnd.Day(), prevEndHM[0], prevEndHM[1], 0, 0, time.FixedZone(prevEnd.Zone()))
	}
	prevBegin = time.Unix(prevEnd.Unix()-nSeconds, 0).UTC()
	return
}

func PrevMonth(curTime time.Time) (prvMonthTime time.Time) {
	curMonth := curTime.Month()
	prvMonthTime = curTime.Add(-28 * DAY_H)
	if prvMonthTime.Month() == curMonth {
		prvMonthTime = prvMonthTime.Add(-3 * DAY_H)
	}
	prvMonthTime = prvMonthTime.Add(-time.Duration(prvMonthTime.Day()-1) * DAY_H)

	return
}

// <- **** TimeAndDate ****

// **** Environment **** ->
func SetEnvIfEmpty(key string, val string) (wasEmpty bool, err error) {
	if v := os.Getenv(key); len(v) > 0 {
		return false, nil
	} else {
		err = os.Setenv(key, val)
		return true, err
	}
}

// <- **** Environment ****

// **** WEBOSpec **** ->
func AddEnvAndDCOptions(opt *getoptions.GetOpt) (pEnv *string, pDC *string) {
	var dataCenter, env string

	defaultDC := os.Getenv(ENV_KEY_FOR_DATACENTER)
	defaultEnv := os.Getenv(ENV_KEY_FOR_ENV)

	if len(defaultEnv) == 0 {
		defaultEnv = DEFAULT_ENV
	}

	opt.StringVar(
		&env, "env", defaultEnv,
		opt.Description("use the specified environment"),
	)

	opt.StringVar(
		&dataCenter, "dc", defaultDC,
		opt.Description("use the specified datacenter"),
	)

	return &env, &dataCenter
}

func PrevSegment() string {
	prevHBegin, _ := PrevInterval(time.Now().UTC(), 1*time.Hour)
	return prevHBegin.Format(SEGMENT_TIME_FORMAT)
}

func SegmentFromUTS(uts int64, nsec ...any) string {
	ns := int64(0)
	if len(nsec) > 0 {
		ns, _ = nsec[0].(int64)
	}
	return time.Unix(uts, ns).Format(SEGMENT_TIME_FORMAT)
}

func SegmentFromTime(ts time.Time) string {
	return ts.UTC().Format(SEGMENT_TIME_FORMAT)
}

func SegmentFromUTCTime(ts time.Time) string {
	return ts.Format(SEGMENT_TIME_FORMAT)
}

// <- **** WEBOSpec ****

// **** Maps **** ->
func KeyExists[KT comparable, VT any](m map[KT]VT, k KT) bool {
	_, ok := m[k]
	return ok
}

// <- **** Maps ****
