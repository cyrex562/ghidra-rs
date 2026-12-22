
uint sqlite3_open16(undefined *param_1,long *param_2)

{
  uint uVar1;
  undefined *puVar2;
  undefined1 (*pauVar3) [16];
  long lVar4;
  ushort uVar5;
  
  *param_2 = 0;
  uVar1 = sqlite3_initialize();
  if (uVar1 != 0) {
    return uVar1;
  }
  uVar1 = 7;
  puVar2 = &DAT_004bac90;
  if (param_1 != (undefined *)0x0) {
    puVar2 = param_1;
  }
  pauVar3 = (undefined1 (*) [16])sqlite3Malloc(0x38);
  if (pauVar3 == (undefined1 (*) [16])0x0) {
    return 7;
  }
  *pauVar3 = (undefined1  [16])0x0;
  *(undefined2 *)(*pauVar3 + 8) = 1;
  *(undefined8 *)pauVar3[3] = 0;
  pauVar3[1] = (undefined1  [16])0x0;
  pauVar3[2] = (undefined1  [16])0x0;
  sqlite3VdbeMemSetStr(pauVar3,puVar2,0xffffffffffffffff,2,0);
  uVar5 = *(ushort *)(*pauVar3 + 8);
  if (((~uVar5 & 0x202) == 0) && ((*pauVar3)[10] == '\x01')) {
    lVar4 = *(long *)pauVar3[1];
    if (lVar4 == 0) goto LAB_00486210;
  }
  else {
    uVar1 = 7;
    if ((uVar5 & 1) != 0) goto LAB_00486210;
    lVar4 = valueToText(pauVar3,1);
    if (lVar4 == 0) {
      uVar5 = *(ushort *)(*pauVar3 + 8);
      goto LAB_00486210;
    }
  }
  uVar1 = openDatabase(lVar4,param_2,6,0);
  uVar5 = *(ushort *)(*pauVar3 + 8);
  if (uVar1 == 0) {
    lVar4 = *(long *)(*(long *)(*param_2 + 0x20) + 0x18);
    uVar1 = 0;
    if ((*(byte *)(lVar4 + 0x72) & 1) == 0) {
      *(undefined1 *)(*param_2 + 0x60) = 2;
      *(undefined1 *)(lVar4 + 0x71) = 2;
    }
  }
  else {
    uVar1 = uVar1 & 0xff;
  }
LAB_00486210:
  if (((uVar5 & 0x2400) != 0) || (*(int *)pauVar3[2] != 0)) {
    vdbeMemClear(pauVar3);
  }
  sqlite3DbFreeNN(*(undefined8 *)(pauVar3[2] + 8),pauVar3);
  return uVar1;
}

