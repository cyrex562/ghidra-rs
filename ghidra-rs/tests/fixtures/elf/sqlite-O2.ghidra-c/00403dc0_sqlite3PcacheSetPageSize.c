
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 sqlite3PcacheSetPageSize(long param_1,undefined4 param_2)

{
  uint uVar1;
  long lVar2;
  ulong uVar3;
  undefined8 uVar4;
  ulong uVar5;
  
  if (*(int *)(param_1 + 0x24) == 0) {
    return 0;
  }
  lVar2 = (*_DAT_004d9228)(param_2,*(int *)(param_1 + 0x28) + 0x48,*(undefined1 *)(param_1 + 0x2c));
  if (lVar2 == 0) {
    uVar4 = 7;
  }
  else {
    uVar1 = *(uint *)(param_1 + 0x1c);
    uVar5 = (ulong)uVar1;
    if ((int)uVar1 < 0) {
      uVar3 = ((long)(int)uVar1 * -0x400) /
              (long)(*(int *)(param_1 + 0x28) + *(int *)(param_1 + 0x24));
      uVar5 = 1000000000;
      if ((long)uVar3 < 0x3b9aca01) {
        uVar5 = uVar3;
      }
    }
    (*DAT_004d9230)(lVar2,uVar5);
    if (*(long *)(param_1 + 0x40) != 0) {
      (*DAT_004d9260)();
    }
    *(long *)(param_1 + 0x40) = lVar2;
    uVar4 = 0;
    *(undefined4 *)(param_1 + 0x24) = param_2;
  }
  return uVar4;
}

