
uint robust_open(undefined8 param_1,uint param_2,uint param_3)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  int *piVar4;
  undefined1 auStack_e0 [16];
  uint local_d0;
  long local_b0;
  
  uVar1 = 0x1a4;
  if (param_3 != 0) {
    uVar1 = param_3;
  }
  while( true ) {
    while (uVar2 = (*(code *)PTR_posixOpen_01118718)(param_1,param_2 | 0x80000,uVar1),
          (int)uVar2 < 0) {
      piVar4 = __errno_location();
      if (*piVar4 != 4) {
        return uVar2;
      }
    }
    if (2 < uVar2) break;
    (*(code *)PTR_close_01118730)(uVar2);
    sqlite3_log(0x1c,"attempt to open \"%s\" as file descriptor %d",param_1,uVar2);
    iVar3 = (*(code *)PTR_posixOpen_01118718)("/dev/null",0,param_3);
    if (iVar3 < 0) {
      return 0xffffffff;
    }
  }
  if (param_3 == 0) {
    return uVar2;
  }
  iVar3 = (*(code *)PTR_fstat64_01118790)(uVar2,auStack_e0);
  if (iVar3 != 0) {
    return uVar2;
  }
  if (local_b0 != 0) {
    return uVar2;
  }
  if ((local_d0 & 0x1ff) == param_3) {
    return uVar2;
  }
  (*(code *)PTR_fchmod_01118868)(uVar2,param_3);
  return uVar2;
}

