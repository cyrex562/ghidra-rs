
undefined1 (*) [16] FUN_14008a8e0(longlong param_1,short param_2,int param_3,undefined8 *param_4)

{
  longlong lVar1;
  int iVar2;
  undefined1 (*pauVar3) [16];
  undefined1 *puVar4;
  longlong lVar5;
  ulonglong uVar6;
  
  lVar5 = (longlong)param_2;
  lVar1 = lVar5 * 2 + 2;
  iVar2 = ((int)param_2 + (int)(lVar5 * 2) + (int)lVar1 + 7U & 0xfffffff8) + param_2 * 8 + 0x70;
  uVar6 = (ulonglong)(iVar2 + param_3);
  if (param_1 == 0) {
    pauVar3 = (undefined1 (*) [16])FUN_140002c10(uVar6);
  }
  else {
    pauVar3 = (undefined1 (*) [16])FUN_14001cfd0(param_1,uVar6);
  }
  if (pauVar3 != (undefined1 (*) [16])0x0) {
    FUN_1400d1de0(pauVar3,0,uVar6);
    *(undefined1 (**) [16])pauVar3[4] = pauVar3 + 7;
    puVar4 = pauVar3[7] + lVar5 * 8;
    *(undefined1 **)pauVar3[1] = puVar4;
    *(undefined1 **)(*pauVar3 + 8) = puVar4 + lVar1;
    *(undefined1 **)(pauVar3[3] + 8) = puVar4 + lVar1 + lVar5 * 2;
    *(short *)pauVar3[6] = param_2;
    *(short *)(pauVar3[5] + 0xe) = param_2 + -1;
    *param_4 = *pauVar3 + iVar2;
  }
  return pauVar3;
}

