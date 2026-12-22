
undefined8 dotlockLock(long param_1,undefined1 param_2)

{
  uint uVar1;
  undefined8 uVar2;
  uint *puVar3;
  
  if (*(char *)(param_1 + 0x1c) != '\0') {
    *(undefined1 *)(param_1 + 0x1c) = param_2;
    utimes(*(char **)(param_1 + 0x28),(timeval *)0x0);
    return 0;
  }
  uVar2 = (*(code *)PTR_mkdir_004db3b8)(*(char **)(param_1 + 0x28),0x1ff);
  if (-1 < (int)uVar2) {
    *(undefined1 *)(param_1 + 0x1c) = param_2;
    return uVar2;
  }
  puVar3 = (uint *)__errno_location();
  uVar1 = *puVar3;
  if (uVar1 == 0x11) {
    return 5;
  }
  if ((int)uVar1 < 0x26) {
    if (0 < (int)uVar1) {
      if ((0x2000012810U >> ((ulong)uVar1 & 0x3f) & 1) != 0) {
        return 5;
      }
      uVar2 = 3;
      if (uVar1 != 1) {
        uVar2 = 0xf0a;
      }
      goto LAB_0040fc12;
    }
  }
  else if (uVar1 == 0x6e) {
    return 5;
  }
  uVar2 = 0xf0a;
LAB_0040fc12:
  *(uint *)(param_1 + 0x20) = uVar1;
  return uVar2;
}

