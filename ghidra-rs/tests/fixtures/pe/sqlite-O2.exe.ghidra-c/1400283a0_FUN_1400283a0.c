
int FUN_1400283a0(longlong param_1,undefined8 param_2)

{
  int *piVar1;
  byte bVar2;
  longlong lVar3;
  short sVar4;
  int iVar5;
  longlong *plVar6;
  longlong *plVar7;
  longlong lVar8;
  
  iVar5 = 0;
  plVar6 = (longlong *)
           (*DAT_14011cb08)(*(undefined8 *)(*(longlong *)(param_1 + 0x118) + 0x40),param_2,0);
  if (plVar6 != (longlong *)0x0) {
    plVar7 = (longlong *)plVar6[1];
    if (*plVar7 == 0) {
      plVar7 = (longlong *)FUN_140026530(*(longlong *)(param_1 + 0x118),(int)param_2,plVar6);
      if (plVar7 == (longlong *)0x0) goto LAB_140028471;
      sVar4 = *(short *)((longlong)plVar7 + 0x36);
    }
    else {
      piVar1 = (int *)(*(longlong *)(param_1 + 0x118) + 0x18);
      *piVar1 = *piVar1 + 1;
      sVar4 = *(short *)((longlong)plVar7 + 0x36) + 1;
      *(short *)((longlong)plVar7 + 0x36) = sVar4;
    }
    if (sVar4 == 1) {
      plVar6 = (longlong *)plVar7[3];
      if ((*(byte *)((longlong)plVar7 + 0x34) & 2) != 0) {
        lVar8 = plVar7[8];
        if ((longlong *)plVar6[2] == plVar7) {
          plVar6[2] = lVar8;
        }
        lVar3 = plVar7[7];
        if (lVar3 == 0) {
          plVar6[1] = lVar8;
          if (lVar8 != 0) goto LAB_1400284d4;
          *plVar6 = 0;
          *(undefined1 *)((longlong)plVar6 + 0x2d) = 2;
        }
        else {
          *(longlong *)(lVar3 + 0x40) = lVar8;
          if (lVar8 == 0) {
            *plVar6 = lVar3;
          }
          else {
LAB_1400284d4:
            *(longlong *)(lVar8 + 0x38) = lVar3;
          }
        }
      }
      *(int *)(plVar6 + 3) = (int)plVar6[3] + -1;
      (*DAT_14011cb10)(plVar6[8],*plVar7,1);
      lVar8 = *(longlong *)(param_1 + 0x70);
      goto LAB_14002850b;
    }
    iVar5 = FUN_140026590((longlong)plVar7);
    if (iVar5 == 0) {
      (**(code **)(param_1 + 0x100))(plVar7);
      bVar2 = *(byte *)((longlong)plVar7 + 0x34);
    }
    else {
      bVar2 = *(byte *)((longlong)plVar7 + 0x34);
    }
    if ((bVar2 & 0x20) != 0) {
      lVar8 = plVar7[5];
      *(int *)(lVar8 + 0x98) = *(int *)(lVar8 + 0x98) + -1;
      plVar7[4] = *(longlong *)(lVar8 + 0xa8);
      *(longlong **)(lVar8 + 0xa8) = plVar7;
      (**(code **)(**(longlong **)(lVar8 + 0x48) + 0x90))
                (*(longlong **)(lVar8 + 0x48),
                 (ulonglong)((int)plVar7[6] - 1) * *(longlong *)(lVar8 + 0xc0),plVar7[1]);
      lVar8 = *(longlong *)(param_1 + 0x70);
      goto LAB_14002850b;
    }
    FUN_1400208a0(plVar7);
  }
LAB_140028471:
  lVar8 = *(longlong *)(param_1 + 0x70);
LAB_14002850b:
  for (; lVar8 != 0; lVar8 = *(longlong *)(lVar8 + 0x40)) {
    *(undefined4 *)(lVar8 + 0x18) = 1;
  }
  return iVar5;
}

