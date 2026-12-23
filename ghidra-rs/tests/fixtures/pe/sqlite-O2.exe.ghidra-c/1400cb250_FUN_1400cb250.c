
void FUN_1400cb250(longlong param_1,longlong *param_2,int *param_3,longlong param_4)

{
  byte bVar1;
  int iVar2;
  longlong lVar3;
  longlong *plVar4;
  longlong *plVar5;
  longlong lVar6;
  longlong lVar7;
  
  if ((param_3 == (int *)0x0) || (iVar2 = *param_3, (longlong)iVar2 < 1)) {
    return;
  }
  lVar7 = 0;
LAB_1400cb2a9:
  if (((param_4 != 0) && ((param_3[lVar7 * 8 + 7] & 3U) == 0)) &&
     (lVar3 = *(longlong *)(param_3 + lVar7 * 8 + 4), lVar3 != 0)) {
    lVar6 = 0;
    do {
      bVar1 = *(byte *)(lVar3 + lVar6);
      if (bVar1 == *(byte *)(param_4 + lVar6)) {
        if ((ulonglong)bVar1 == 0) goto code_r0x0001400cb2f2;
      }
      else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_4 + lVar6)]) break;
      lVar6 = lVar6 + 1;
    } while( true );
  }
  goto LAB_1400cb2a0;
code_r0x0001400cb2f2:
  plVar5 = *(longlong **)(param_1 + 0x188);
  if (plVar5 != (longlong *)0x0) {
    plVar4 = (longlong *)(param_1 + 0x188);
    if (*plVar5 != lVar3) {
      do {
        plVar4 = plVar5;
        plVar5 = (longlong *)plVar4[3];
        if (plVar5 == (longlong *)0x0) goto LAB_1400cb2a0;
      } while (*plVar5 != lVar3);
      plVar4 = plVar4 + 3;
    }
    *plVar4 = plVar5[3];
    plVar5[3] = *param_2;
    *param_2 = (longlong)plVar5;
    *(int *)(param_2 + 1) = (int)param_2[1] + 1;
  }
LAB_1400cb2a0:
  lVar7 = lVar7 + 1;
  if (lVar7 == iVar2) {
    return;
  }
  goto LAB_1400cb2a9;
}

