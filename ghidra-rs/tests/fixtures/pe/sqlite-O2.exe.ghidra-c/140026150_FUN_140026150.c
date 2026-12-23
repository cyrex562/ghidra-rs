
int FUN_140026150(longlong *param_1,uint param_2,undefined8 *param_3,ulonglong param_4)

{
  int *piVar1;
  char cVar2;
  ulonglong uVar3;
  longlong lVar4;
  int iVar5;
  longlong *plVar6;
  longlong *plVar7;
  longlong lVar8;
  
  if (param_2 == 0) {
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0xe31f);
    return 0xb;
  }
  plVar6 = (longlong *)(*DAT_14011cb08)(*(undefined8 *)(param_1[0x23] + 0x40));
  if (plVar6 == (longlong *)0x0) {
    lVar4 = param_1[0x23];
    iVar5 = 7;
    if (*(char *)(lVar4 + 0x2d) == '\x02') goto LAB_140026437;
    iVar5 = (*DAT_14011cb00)(*(undefined8 *)(lVar4 + 0x40));
    if (*(int *)(lVar4 + 0x20) < iVar5) {
      for (lVar8 = *(longlong *)(lVar4 + 0x10); lVar8 != 0; lVar8 = *(longlong *)(lVar8 + 0x40)) {
        if ((*(short *)(lVar8 + 0x36) == 0) && ((*(byte *)(lVar8 + 0x34) & 8) == 0)) {
          *(longlong *)(lVar4 + 0x10) = lVar8;
          goto LAB_14002623e;
        }
      }
      *(undefined8 *)(lVar4 + 0x10) = 0;
      for (lVar8 = *(longlong *)(lVar4 + 8); lVar8 != 0; lVar8 = *(longlong *)(lVar8 + 0x40)) {
        if (*(short *)(lVar8 + 0x36) == 0) goto LAB_14002623e;
      }
    }
    goto LAB_140026256;
  }
LAB_140026191:
  plVar7 = (longlong *)plVar6[1];
  if (*plVar7 == 0) {
    plVar7 = (longlong *)FUN_140026530(param_1[0x23],param_2,plVar6);
  }
  else {
    piVar1 = (int *)(param_1[0x23] + 0x18);
    *piVar1 = *piVar1 + 1;
    *(short *)((longlong)plVar7 + 0x36) = *(short *)((longlong)plVar7 + 0x36) + 1;
  }
  *param_3 = plVar7;
  if (((param_4 & 1) == 0) && (plVar7[5] != 0)) {
    *(int *)(param_1 + 0x1e) = (int)param_1[0x1e] + 1;
    return 0;
  }
  uVar3 = param_1[0x18];
  if (((longlong)(int)DAT_14011ca20 | uVar3) >> 0x20 == 0) {
    iVar5 = (int)((ulonglong)DAT_14011ca20 / (uVar3 & 0xffffffff));
  }
  else {
    iVar5 = (int)((longlong)(int)DAT_14011ca20 / (longlong)uVar3);
  }
  if (param_2 == iVar5 + 1U) {
    iVar5 = 0xb;
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0xe33f);
  }
  else {
    plVar7[5] = (longlong)param_1;
    if (((*(longlong *)param_1[9] == 0) || ((param_4 & 1) != 0)) ||
       (*(uint *)(param_1 + 4) < param_2)) {
      iVar5 = 0xd;
      if (param_2 <= *(uint *)((longlong)param_1 + 0xbc)) {
        if ((param_4 & 1) != 0) {
          if (DAT_14011ea70 != (code *)0x0) {
            (*DAT_14011ea70)();
          }
          if (param_2 <= *(uint *)((longlong)param_1 + 0x24)) {
            FUN_140023c70((uint *)param_1[8],param_2);
          }
          FUN_140023640((longlong)param_1,param_2);
          if (DAT_14011ea78 != (code *)0x0) {
            (*DAT_14011ea78)();
          }
        }
        FUN_1400d1de0((undefined1 (*) [16])plVar7[1],0,param_1[0x18]);
        return 0;
      }
    }
    else {
      *(int *)((longlong)param_1 + 0xf4) = *(int *)((longlong)param_1 + 0xf4) + 1;
      iVar5 = FUN_140026590((longlong)plVar7);
      if (iVar5 == 0) {
        return 0;
      }
    }
  }
  plVar6 = (longlong *)plVar7[3];
  if ((*(byte *)((longlong)plVar7 + 0x34) & 2) != 0) {
    lVar4 = plVar7[8];
    if ((longlong *)plVar6[2] == plVar7) {
      plVar6[2] = lVar4;
    }
    lVar8 = plVar7[7];
    if (lVar8 == 0) {
      plVar6[1] = lVar4;
      if (lVar4 != 0) goto LAB_14002641c;
      *plVar6 = 0;
      *(undefined1 *)((longlong)plVar6 + 0x2d) = 2;
    }
    else {
      *(longlong *)(lVar8 + 0x40) = lVar4;
      if (lVar4 == 0) {
        *plVar6 = lVar8;
      }
      else {
LAB_14002641c:
        *(longlong *)(lVar4 + 0x38) = lVar8;
      }
    }
  }
  *(int *)(plVar6 + 3) = (int)plVar6[3] + -1;
  (*DAT_14011cb10)(plVar6[8]);
LAB_140026437:
  if (*(int *)(param_1[0x23] + 0x18) == 0) {
    cVar2 = *(char *)((longlong)param_1 + 0x15);
    if (cVar2 != '\0') {
      if (cVar2 == '\x01') {
        if ((char)param_1[1] == '\0') {
          FUN_140026790(param_1,0,0);
        }
      }
      else if (cVar2 != '\x06') {
        if (DAT_14011ea70 != (code *)0x0) {
          (*DAT_14011ea70)();
        }
        FUN_140026690(param_1);
        if (DAT_14011ea78 != (code *)0x0) {
          (*DAT_14011ea78)();
        }
      }
    }
    FUN_140026d50((longlong)param_1);
  }
  *param_3 = 0;
  return iVar5;
LAB_14002623e:
  iVar5 = (**(code **)(lVar4 + 0x30))(*(undefined8 *)(lVar4 + 0x38));
  if ((iVar5 != 5) && (iVar5 != 0)) goto LAB_140026437;
LAB_140026256:
  plVar6 = (longlong *)(*DAT_14011cb08)(*(undefined8 *)(lVar4 + 0x40));
  iVar5 = 7;
  if (plVar6 == (longlong *)0x0) goto LAB_140026437;
  goto LAB_140026191;
}

