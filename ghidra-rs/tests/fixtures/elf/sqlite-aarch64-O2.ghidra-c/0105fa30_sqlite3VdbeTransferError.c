
undefined4 sqlite3VdbeTransferError(long *param_1)

{
  long lVar1;
  code *pcVar2;
  undefined8 *puVar3;
  long lVar4;
  long lVar5;
  
  pcVar2 = sqlite3Hooks_0;
  lVar5 = *param_1;
  lVar1 = param_1[7];
  if (param_1[0x16] == 0) {
    lVar4 = *(long *)(lVar5 + 0x188);
    if (lVar4 != 0) {
      if ((*(ushort *)(lVar4 + 8) & 0x2400) == 0) {
        *(undefined2 *)(lVar4 + 8) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull();
      }
    }
    goto LAB_0105fad4;
  }
  *(char *)(lVar5 + 100) = *(char *)(lVar5 + 100) + '\x01';
  if (pcVar2 != (code *)0x0) {
    (*pcVar2)();
  }
  puVar3 = *(undefined8 **)(lVar5 + 0x188);
  if (puVar3 == (undefined8 *)0x0) {
    puVar3 = (undefined8 *)sqlite3DbMallocRawNN(lVar5,0x38);
    if (puVar3 != (undefined8 *)0x0) {
      puVar3[1] = 0;
      *puVar3 = 0;
      puVar3[3] = 0;
      puVar3[2] = 0;
      puVar3[5] = 0;
      puVar3[4] = 0;
      *(undefined2 *)(puVar3 + 1) = 1;
      puVar3[5] = lVar5;
      puVar3[6] = 0;
      *(undefined8 **)(lVar5 + 0x188) = puVar3;
      goto LAB_0105faa4;
    }
    *(undefined8 *)(lVar5 + 0x188) = 0;
  }
  else {
LAB_0105faa4:
    sqlite3VdbeMemSetStr(puVar3,param_1[0x16],0xffffffffffffffff,1,0xffffffffffffffff);
  }
  if (sqlite3Hooks_1 != (code *)0x0) {
    (*sqlite3Hooks_1)();
  }
  *(char *)(lVar5 + 100) = *(char *)(lVar5 + 100) + -1;
LAB_0105fad4:
  *(int *)(lVar5 + 0x50) = (int)lVar1;
  return (int)lVar1;
}

