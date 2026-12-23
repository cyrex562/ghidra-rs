
ulonglong FUN_14004d1a0(longlong param_1,uint param_2,ulonglong *param_3,undefined8 *param_4)

{
  ulonglong *puVar1;
  longlong lVar2;
  int iVar3;
  int iVar4;
  undefined1 (*pauVar5) [16];
  undefined8 *puVar6;
  ulonglong uVar7;
  longlong lVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  bool bVar11;
  ulonglong local_60;
  longlong local_58;
  ulonglong *local_50;
  undefined8 *local_48;
  
  uVar7 = *param_3;
  iVar4 = 2;
  do {
    iVar3 = iVar4;
    iVar4 = iVar3 * 2;
  } while (iVar3 < (int)param_2);
  local_58 = param_1;
  if ((DAT_14011cbb8 == (code *)0x0) || (iVar4 = (*DAT_14011cbb8)(100), iVar4 == 0)) {
    uVar9 = (ulonglong)(iVar3 * 0x54 + 0x20);
    pauVar5 = (undefined1 (*) [16])FUN_140002c10(uVar9);
    if (pauVar5 == (undefined1 (*) [16])0x0) goto LAB_14004d2e9;
    local_50 = param_3;
    FUN_1400d1de0(pauVar5,0,uVar9);
    *(int *)*pauVar5 = iVar3;
    *(undefined8 *)(*pauVar5 + 8) = 0;
    *(undefined1 (**) [16])(pauVar5[1] + 8) = pauVar5 + 2;
    *(undefined1 (**) [16])pauVar5[1] = pauVar5 + (longlong)iVar3 * 5 + 2;
    *param_4 = pauVar5;
    local_48 = param_4;
    if ((int)param_2 < 1) {
      bVar11 = true;
      uVar9 = 0;
    }
    else {
      puVar6 = (undefined8 *)(local_58 + 0x48);
      uVar10 = 1;
      lVar8 = 0;
      do {
        lVar2 = *(longlong *)(pauVar5[1] + 8);
        puVar1 = (ulonglong *)(lVar2 + lVar8);
        uVar9 = FUN_14004d350(local_58,puVar1,puVar6,uVar7);
        if ((int)uVar9 != 0) {
LAB_14004d2fb:
          uVar7 = *(ulonglong *)(lVar2 + 8 + lVar8);
          param_4 = local_48;
          param_3 = local_50;
          goto LAB_14004d31a;
        }
        local_60 = 0;
        uVar9 = FUN_14004d4b0(puVar1,&local_60);
        *(ulonglong *)(lVar2 + 8 + lVar8) = local_60 + *(longlong *)(lVar2 + lVar8);
        if ((int)uVar9 != 0) goto LAB_14004d2fb;
        uVar9 = FUN_14004d570(puVar1);
        uVar7 = *(ulonglong *)(lVar2 + 8 + lVar8);
        bVar11 = (int)uVar9 == 0;
        if (param_2 <= uVar10) break;
        lVar8 = lVar8 + 0x50;
        uVar10 = uVar10 + 1;
      } while ((int)uVar9 == 0);
    }
    param_4 = local_48;
    param_3 = local_50;
    if (bVar11) goto LAB_14004d32e;
  }
  else {
LAB_14004d2e9:
    *param_4 = 0;
    uVar9 = 7;
    pauVar5 = (undefined1 (*) [16])0x0;
  }
LAB_14004d31a:
  uVar9 = uVar9 & 0xffffffff;
  FUN_140031f10((int *)pauVar5);
  *param_4 = 0;
LAB_14004d32e:
  *param_3 = uVar7;
  return uVar9;
}

