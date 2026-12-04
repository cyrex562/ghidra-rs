
longlong FUN_140042fe0(longlong *param_1,undefined8 param_2,ulonglong param_3,undefined1 **param_4)

{
  char *pcVar1;
  longlong *plVar2;
  undefined1 **ppuVar3;
  longlong lVar4;
  longlong *plVar5;
  char *pcVar6;
  undefined8 uVar7;
  longlong lVar8;
  ulonglong uVar9;
  char *pcVar10;
  char *pcVar12;
  longlong lVar11;
  
  ppuVar3 = FUN_14003ae30(param_1,param_2,param_3,param_4);
  if ((ppuVar3 != (undefined1 **)0x0) && (lVar4 = FUN_1400402c0(param_1), lVar4 != 0)) {
    pcVar10 = (char *)*param_1;
    pcVar1 = (char *)param_1[1];
    pcVar6 = pcVar10;
    if ((pcVar10 != pcVar1) && (*pcVar10 == 'n')) {
      pcVar6 = pcVar10 + 1;
      *param_1 = (longlong)pcVar6;
    }
    if (pcVar1 == pcVar6) {
      pcVar10 = (char *)0x0;
      lVar11 = 0;
    }
    else {
      param_3 = (ulonglong)((int)*pcVar6 - 0x30U);
      lVar11 = 0;
      if ((int)*pcVar6 - 0x30U < 10) {
        do {
          param_3 = (ulonglong)((int)*pcVar6 - 0x30U);
          if (9 < (int)*pcVar6 - 0x30U) {
            pcVar12 = pcVar6;
            goto LAB_14004308d;
          }
          pcVar6 = pcVar6 + 1;
          *param_1 = (longlong)pcVar6;
        } while (pcVar6 != pcVar1);
        pcVar12 = pcVar1;
LAB_14004308d:
        lVar11 = (longlong)pcVar12 - (longlong)pcVar10;
      }
      else {
        pcVar10 = (char *)0x0;
      }
    }
    if ((pcVar6 != pcVar1) && (*pcVar6 == 'E')) {
      *param_1 = (longlong)(pcVar6 + 1);
      plVar2 = (longlong *)param_1[0x266];
      lVar8 = plVar2[1];
      uVar9 = lVar8 - 0xfc0;
      plVar5 = plVar2;
      if (uVar9 < 0xfffffffffffff010) {
        uVar7 = 0x1000;
        plVar5 = malloc(0x1000);
        if (plVar5 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
          FUN_140005b00(uVar7,uVar9,param_3,param_4);
        }
        *plVar5 = (longlong)plVar2;
        plVar5[1] = 0;
        param_1[0x266] = (longlong)plVar5;
        lVar8 = 0;
      }
      plVar5[1] = lVar8 + 0x30;
      *(undefined2 *)((longlong)plVar5 + lVar8 + 0x18) = 0x4245;
      *(byte *)((longlong)plVar5 + lVar8 + 0x1a) =
           *(byte *)((longlong)plVar5 + lVar8 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar5 + lVar8 + 0x10) = &PTR_FUN_140065f78;
      *(undefined1 ***)((longlong)plVar5 + lVar8 + 0x20) = ppuVar3;
      *(longlong *)((longlong)plVar5 + lVar8 + 0x28) = lVar4;
      *(char **)((longlong)plVar5 + lVar8 + 0x30) = pcVar10;
      *(longlong *)((longlong)plVar5 + lVar8 + 0x38) = lVar11;
      return (longlong)plVar5 + lVar8 + 0x10;
    }
  }
  return 0;
}

