
undefined4 sqlite3VdbeTransferError(long *param_1)

{
  undefined4 uVar1;
  long lVar2;
  code *pcVar3;
  long lVar4;
  
  pcVar3 = sqlite3Hooks;
  lVar2 = *param_1;
  uVar1 = (undefined4)param_1[7];
  if (param_1[0x16] == 0) {
    lVar4 = *(long *)(lVar2 + 0x188);
    if (lVar4 != 0) {
      if ((*(byte *)(lVar4 + 9) & 0x24) == 0) {
        *(undefined2 *)(lVar4 + 8) = 1;
        *(undefined4 *)(lVar2 + 0x50) = uVar1;
        return uVar1;
      }
      vdbeMemClearExternAndSetNull();
    }
    goto LAB_0041c107;
  }
  *(char *)(lVar2 + 100) = *(char *)(lVar2 + 100) + '\x01';
  if (pcVar3 != (code *)0x0) {
    (*pcVar3)();
  }
  lVar4 = *(long *)(lVar2 + 0x188);
  if (lVar4 == 0) {
    lVar4 = sqlite3DbMallocZero(lVar2,0x38);
    if (lVar4 != 0) {
      *(long *)(lVar4 + 0x28) = lVar2;
      *(undefined2 *)(lVar4 + 8) = 1;
      *(long *)(lVar2 + 0x188) = lVar4;
      goto LAB_0041c0d6;
    }
    *(undefined8 *)(lVar2 + 0x188) = 0;
  }
  else {
LAB_0041c0d6:
    sqlite3VdbeMemSetStr(lVar4,param_1[0x16],0xffffffffffffffff,1,0xffffffffffffffff);
  }
  if (DAT_004db888 != (code *)0x0) {
    (*DAT_004db888)();
  }
  *(char *)(lVar2 + 100) = *(char *)(lVar2 + 100) + -1;
LAB_0041c107:
  *(undefined4 *)(lVar2 + 0x50) = uVar1;
  return uVar1;
}

