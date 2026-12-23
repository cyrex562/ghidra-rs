
int FUN_1400299f0(longlong *param_1,longlong param_2,uint param_3,uint param_4,longlong param_5)

{
  longlong lVar1;
  longlong *plVar2;
  code *pcVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  char cVar7;
  longlong lVar8;
  int *piVar9;
  undefined8 uVar10;
  longlong lVar11;
  int local_44;
  
  if (param_1 == (longlong *)0x0) {
    return 0;
  }
  iVar6 = 0;
  if (param_5 == 0) {
LAB_140029ac5:
    iVar4 = 0;
  }
  else {
    iVar4 = (**(code **)(*(longlong *)param_1[1] + 0x38))((longlong *)param_1[1],4);
    if (iVar4 == 0) {
      if (*(char *)((longlong)param_1 + 0x3f) == '\0') {
        *(undefined1 *)((longlong)param_1 + 0x3f) = 1;
      }
      uVar10 = 0;
      iVar4 = FUN_140029c70((longlong)param_1,param_2,(char *)0x0,(undefined *)0x0,0,param_3,param_4
                            ,param_5,(undefined4 *)0x0,(undefined4 *)0x0);
      if (iVar4 == 0) {
        local_44 = -1;
        iVar6 = 1;
        if (*(longlong *)param_1[1] != 0) {
          piVar9 = &local_44;
          (**(code **)(*(longlong *)param_1[1] + 0x50))();
          if (local_44 == 1) {
            if (param_1[4] < 0) {
              iVar6 = 0;
            }
            else {
              iVar6 = 0;
              FUN_140024230((longlong)param_1,0,piVar9,uVar10);
            }
          }
        }
        goto LAB_140029ac5;
      }
    }
    iVar6 = 0;
  }
  cVar7 = *(char *)((longlong)param_1 + 0x3f);
  if ((cVar7 == '\x02') || (*(char *)((longlong)param_1 + 0x46) != '\0')) {
    iVar5 = (int)param_1[5];
    if (0 < iVar5) {
      lVar8 = param_1[6];
      lVar11 = 0;
      do {
        lVar1 = *(longlong *)(lVar8 + lVar11 * 8);
        if (lVar1 != 0) {
          if (DAT_14011ca28 != 0) {
            iVar5 = (*DAT_14011ca60)(lVar1);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(lVar1);
          lVar8 = param_1[6];
          iVar5 = (int)param_1[5];
        }
        *(undefined8 *)(lVar8 + lVar11 * 8) = 0;
        lVar11 = lVar11 + 1;
      } while (lVar11 < iVar5);
      cVar7 = *(char *)((longlong)param_1 + 0x3f);
    }
    if (cVar7 == '\x02') goto LAB_140029b5a;
  }
  (**(code **)(*(longlong *)param_1[1] + 0x80))((longlong *)param_1[1],iVar6);
LAB_140029b5a:
  plVar2 = (longlong *)param_1[2];
  if (*plVar2 != 0) {
    (**(code **)(*plVar2 + 8))(plVar2);
    *plVar2 = 0;
  }
  if (iVar6 != 0) {
    if (DAT_14011ea70 != (code *)0x0) {
      (*DAT_14011ea70)();
    }
    pcVar3 = *(code **)(*param_1 + 0x30);
    if (pcVar3 != (code *)0x0) {
      (*pcVar3)(*param_1,param_1[0x10],0);
    }
    if (DAT_14011ea78 != (code *)0x0) {
      (*DAT_14011ea78)();
    }
  }
  lVar8 = param_1[6];
  if (lVar8 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar6 = (*DAT_14011ca60)(lVar8);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar8);
  }
  if (DAT_14011ca28 != 0) {
    iVar6 = (*DAT_14011ca60)(param_1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(param_1);
  return iVar4;
}

