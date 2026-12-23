
longlong FUN_14008a7b0(longlong *param_1,longlong param_2)

{
  int *piVar1;
  byte bVar2;
  byte bVar3;
  ulonglong *puVar4;
  longlong *plVar5;
  longlong lVar6;
  longlong lVar7;
  
  if (*(longlong *)(param_2 + 8) == 0) {
    plVar5 = (longlong *)(param_2 + 0x10);
  }
  else {
    plVar5 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
    lVar6 = -0x100000000;
    do {
      lVar6 = lVar6 + 0x100000000;
      lVar7 = *plVar5;
      plVar5 = plVar5 + 4;
    } while (lVar7 != *(longlong *)(param_2 + 8));
    plVar5 = (longlong *)(*(longlong *)(*param_1 + 0x20) + (lVar6 >> 0x1b));
  }
  lVar6 = FUN_140011020(param_1,0,*(byte **)(param_2 + 0x18),*plVar5);
  puVar4 = *(ulonglong **)(param_2 + 0x28);
  if (puVar4 != (ulonglong *)0x0) {
    lVar7 = *param_1;
    if ((lVar7 == 0) || (*(longlong *)(lVar7 + 0x300) == 0)) {
      piVar1 = (int *)((longlong)puVar4 + 0x2c);
      *piVar1 = *piVar1 + -1;
      if (*piVar1 != 0) goto LAB_14008a846;
    }
    FUN_140054e50(lVar7,puVar4);
  }
LAB_14008a846:
  *(longlong *)(param_2 + 0x28) = lVar6;
  if (lVar6 == 0) {
    lVar6 = 0;
  }
  else {
    *(int *)(lVar6 + 0x2c) = *(int *)(lVar6 + 0x2c) + 1;
    if ((*(byte *)(param_2 + 0x48) & 2) != 0) {
      plVar5 = *(longlong **)(lVar6 + 0x10);
      if (plVar5 != (longlong *)0x0) {
LAB_14008a86d:
        lVar7 = 0;
        do {
          bVar2 = *(byte *)(*plVar5 + lVar7);
          bVar3 = *(byte *)(*(longlong *)(param_2 + 0x68) + lVar7);
          if (bVar2 == bVar3) {
            if ((ulonglong)bVar2 == 0) {
              *(longlong **)(param_2 + 0x70) = plVar5;
              return lVar6;
            }
          }
          else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[bVar3]) goto LAB_14008a8a5;
          lVar7 = lVar7 + 1;
        } while( true );
      }
LAB_14008a8ae:
      FUN_1400117e0(param_1);
      lVar6 = 0;
      *(undefined1 *)((longlong)param_1 + 0x1d) = 1;
    }
  }
  return lVar6;
LAB_14008a8a5:
  plVar5 = (longlong *)plVar5[5];
  if (plVar5 == (longlong *)0x0) goto LAB_14008a8ae;
  goto LAB_14008a86d;
}

