
void FUN_1400cb330(longlong param_1,longlong *param_2,longlong *param_3,longlong param_4)

{
  byte bVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  longlong *plVar5;
  longlong *plVar6;
  longlong lVar7;
  longlong lVar8;
  
  if ((param_3 == (longlong *)0x0) || (lVar4 = param_3[1], (longlong)(int)lVar4 < 1)) {
    return;
  }
  lVar2 = *param_3;
  lVar8 = 0;
LAB_1400cb389:
  if ((param_4 != 0) && (lVar3 = *(longlong *)(lVar2 + lVar8 * 0x10), lVar3 != 0)) {
    lVar7 = 0;
    do {
      bVar1 = *(byte *)(lVar3 + lVar7);
      if (bVar1 == *(byte *)(param_4 + lVar7)) {
        if ((ulonglong)bVar1 == 0) goto code_r0x0001400cb3d2;
      }
      else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_4 + lVar7)]) break;
      lVar7 = lVar7 + 1;
    } while( true );
  }
  goto LAB_1400cb380;
code_r0x0001400cb3d2:
  plVar6 = *(longlong **)(param_1 + 0x188);
  if (plVar6 != (longlong *)0x0) {
    plVar5 = (longlong *)(param_1 + 0x188);
    if (*plVar6 != lVar3) {
      do {
        plVar5 = plVar6;
        plVar6 = (longlong *)plVar5[3];
        if (plVar6 == (longlong *)0x0) goto LAB_1400cb380;
      } while (*plVar6 != lVar3);
      plVar5 = plVar5 + 3;
    }
    *plVar5 = plVar6[3];
    plVar6[3] = *param_2;
    *param_2 = (longlong)plVar6;
    *(int *)(param_2 + 1) = (int)param_2[1] + 1;
  }
LAB_1400cb380:
  lVar8 = lVar8 + 1;
  if (lVar8 == (int)lVar4) {
    return;
  }
  goto LAB_1400cb389;
}

