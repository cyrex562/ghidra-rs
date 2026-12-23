
undefined8 dotlockLock(long param_1,undefined1 param_2)

{
  uint uVar1;
  undefined8 uVar2;
  uint *puVar3;
  
  if (*(char *)(param_1 + 0x1c) == '\0') {
    uVar2 = (*(code *)PTR_mkdir_011188c8)(*(char **)(param_1 + 0x28),0x1ff);
    if ((int)uVar2 < 0) {
      puVar3 = (uint *)__errno_location();
      uVar1 = *puVar3;
      uVar2 = 5;
      if (uVar1 < 0x26) {
        if ((1L << ((ulong)uVar1 & 0x3f) & 0x2000032810U) != 0) {
          return 5;
        }
        if ((ulong)uVar1 == 1) {
          *(uint *)(param_1 + 0x20) = uVar1;
          return 3;
        }
      }
      if (uVar1 != 0x6e) {
        uVar2 = 0xf0a;
        *(uint *)(param_1 + 0x20) = uVar1;
      }
    }
    else {
      *(undefined1 *)(param_1 + 0x1c) = param_2;
    }
  }
  else {
    *(undefined1 *)(param_1 + 0x1c) = param_2;
    utimes(*(char **)(param_1 + 0x28),(timeval *)0x0);
    uVar2 = 0;
  }
  return uVar2;
}

