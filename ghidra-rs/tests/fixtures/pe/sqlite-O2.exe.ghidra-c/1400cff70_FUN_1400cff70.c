
undefined1 (*) [16] FUN_1400cff70(int param_1,int param_2,int param_3)

{
  short sVar1;
  int iVar2;
  undefined1 (*pauVar3) [16];
  ulonglong uVar4;
  undefined1 (*pauVar5) [16];
  undefined *puVar6;
  
  uVar4 = (ulonglong)(DAT_14011eaec * 0x50 + 0x58);
  pauVar3 = (undefined1 (*) [16])FUN_140002c10(uVar4);
  if (pauVar3 != (undefined1 (*) [16])0x0) {
    FUN_1400d1de0(pauVar3,0,uVar4);
    if (DAT_14011eaec == 0) {
      puVar6 = &DAT_14011ea98;
      sVar1 = DAT_14011eac6;
    }
    else {
      puVar6 = pauVar3[5] + 8;
      *(undefined4 *)(pauVar3[6] + 8) = 10;
      sVar1 = *(short *)(pauVar3[8] + 6);
    }
    if (sVar1 == 0) {
      *(undefined2 *)(puVar6 + 0x2e) = 1;
      *(undefined **)(puVar6 + 0x40) = puVar6 + 0x18;
      *(undefined **)(puVar6 + 0x48) = puVar6 + 0x18;
    }
    *(undefined **)*pauVar3 = puVar6;
    *(int *)pauVar3[1] = param_1;
    *(int *)(pauVar3[1] + 4) = param_2;
    *(int *)(pauVar3[1] + 8) = param_1 + param_2 + 0x38;
    *(uint *)(pauVar3[1] + 0xc) = (uint)(param_3 != 0);
    FUN_1400d04d0((longlong)pauVar3);
    if (param_3 == 0) {
      pauVar5 = pauVar3 + 3;
    }
    else {
      *(undefined4 *)pauVar3[2] = 10;
      iVar2 = *(int *)(puVar6 + 0xc);
      *(int *)(puVar6 + 0xc) = iVar2 + 10;
      *(int *)(puVar6 + 0x10) = *(int *)(puVar6 + 8) - iVar2;
      pauVar5 = (undefined1 (*) [16])(puVar6 + 0x14);
    }
    *(undefined1 (**) [16])(*pauVar3 + 8) = pauVar5;
    if (*(int *)(pauVar3[3] + 0xc) != 0) {
      return pauVar3;
    }
    FUN_1400d0320((longlong *)pauVar3);
  }
  return (undefined1 (*) [16])0x0;
}

