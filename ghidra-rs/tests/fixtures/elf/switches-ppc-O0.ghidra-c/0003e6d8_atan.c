
/* WARNING: Unknown calling convention */

f64 atan(f64 x)

{
  bool bVar1;
  ulonglong uVar2;
  char *pcVar3;
  undefined1 local_14 [4];
  uint local_10;
  
  local_10 = (uint)((ulonglong)x >> 0x20);
                    /* Unresolved local var: u64 hx@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: ?usize id@[???]
                       Unresolved local var: f64 x_@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s1@[???]
                       Unresolved local var: f64 s2@[???] */
  uVar2 = (ulonglong)local_10;
  pcVar3 = (char *)(local_10 >> 0x14 & 0x7ff);
  if (pcVar3 < (char *)0x441) {
    bVar1 = (local_10 >> 0x12 & 0x1fff) < 0xff7;
    pcVar3 = (char *)(local_10 & 0x7fffffff);
    if (bVar1) {
      if ((local_10 >> 0x16 & 0x1ff) < 0xf9) {
        uVar2 = (ulonglong)local_10 & 0x7ff00000;
        if (((ulonglong)x & 0x7ff0000000000000) == 0) {
          return (f64)(CONCAT44(local_14,local_10) & 0xffffffff7fffffff);
        }
        goto LAB_0003e8fc;
      }
    }
    else {
                    /* Unresolved local var: f64 x_@[???] */
      if ((local_10 >> 0x10 & 0x7fff) < 0x3ff3) {
        if ((local_10 >> 0x11 & 0x3fff) < 0x1ff3) {
          pcVar3 = (char *)0x0;
        }
        else {
          pcVar3 = (char *)0x1;
        }
      }
      else if ((local_10 >> 0xf & 0xffff) < 0x8007) {
        pcVar3 = (char *)0x2;
      }
      else {
        pcVar3 = (char *)0x3;
      }
    }
    if (bVar1) {
      return (f64)CONCAT44(local_10,pcVar3);
    }
                    /* Unresolved local var: usize id_@[???]
                       Unresolved local var: f64 z_@[???] */
    pcVar3 = "/dev/tty" + (int)pcVar3 * 8;
    if ((longlong)x < 0) {
      return (f64)CONCAT44(local_10,pcVar3);
    }
  }
  else if (!NAN((double)x)) {
    uVar2 = (~uVar2 & 0xffffffff) >> 0x1c & 8;
    pcVar3 = &DAT_000103d8;
  }
LAB_0003e8fc:
  return (f64)CONCAT44((int)uVar2,pcVar3);
}

