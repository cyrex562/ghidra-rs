
int FUN_14002ba00(longlong *param_1)

{
  longlong lVar1;
  int *piVar2;
  int iVar3;
  int iVar4;
  undefined1 (*pauVar5) [16];
  char cVar6;
  undefined4 uVar7;
  longlong *plVar8;
  longlong lVar9;
  code *pcVar10;
  code *pcVar11;
  ulonglong uVar12;
  longlong lVar13;
  longlong local_50;
  undefined4 local_48;
  uint local_44;
  
  if ((char)param_1[1] == '\0') {
    uVar7 = 0;
  }
  else {
    plVar8 = param_1;
    if (3 < *(byte *)((longlong)param_1 + 0x16)) {
      plVar8 = (longlong *)CONCAT71((int7)((ulonglong)param_1 >> 8),2);
      uVar7 = SUB84(plVar8,0);
      if (*(byte *)((longlong)param_1 + 0x16) != 5) goto LAB_14002ba42;
    }
    uVar7 = (undefined4)CONCAT71((int7)((ulonglong)plVar8 >> 8),2);
    if (*(char *)((longlong)param_1 + 0x11) == '\0') {
      plVar8 = (longlong *)param_1[9];
      iVar3 = (**(code **)(*plVar8 + 0x38))();
      if (iVar3 != 0) {
        lVar9 = *(longlong *)param_1[9];
        if (lVar9 != 0) {
          if (*(char *)((longlong)param_1 + 0x11) == '\0') {
            (**(code **)(lVar9 + 0x40))((longlong *)param_1[9],1);
          }
          if (*(char *)((longlong)param_1 + 0x16) != '\x05') {
            *(undefined1 *)((longlong)param_1 + 0x16) = 1;
          }
        }
        *(char *)((longlong)param_1 + 0x17) = (char)param_1[2];
        goto LAB_14002bc60;
      }
      uVar7 = (undefined4)
              CONCAT71((int7)((ulonglong)plVar8 >> 8),((char)param_1[1] != '\0') * '\x02');
    }
    *(undefined1 *)((longlong)param_1 + 0x16) = 4;
  }
LAB_14002ba42:
  lVar9 = *param_1;
  plVar8 = (longlong *)param_1[9];
  lVar13 = param_1[0x25];
  lVar1 = param_1[0x19];
  param_1[0x24] = 0;
  uVar12 = (longlong)*(int *)(lVar9 + 4) + 0x90;
  local_48 = uVar7;
  pauVar5 = (undefined1 (*) [16])FUN_140002c10(uVar12);
  if (pauVar5 == (undefined1 (*) [16])0x0) {
    iVar3 = 7;
    goto LAB_14002bc60;
  }
  FUN_1400d1de0(pauVar5,0,uVar12);
  *(longlong *)*pauVar5 = lVar9;
  *(undefined1 (**) [16])pauVar5[1] = pauVar5 + 9;
  *(longlong **)(*pauVar5 + 8) = plVar8;
  *(undefined2 *)(pauVar5[3] + 0xc) = 0xffff;
  *(longlong *)pauVar5[2] = lVar1;
  *(longlong *)pauVar5[8] = lVar13;
  *(undefined2 *)(pauVar5[4] + 4) = 0x101;
  pauVar5[3][0xf] = (char)local_48;
  local_44 = 0x80006;
  iVar3 = (**(code **)(lVar9 + 0x28))(lVar9,lVar13,pauVar5 + 9,0x80006,&local_44);
  if (iVar3 == 0) {
    if ((local_44 & 1) != 0) {
      pauVar5[4][2] = 1;
    }
    if (*plVar8 != 0) {
      uVar12 = (**(code **)(*plVar8 + 0x60))(plVar8);
      if ((uVar12 & 0x400) != 0) {
        pauVar5[4][4] = 0;
      }
      if ((uVar12 & 0x1000) != 0) {
        pauVar5[4][5] = 0;
      }
    }
    param_1[0x24] = (longlong)pauVar5;
    iVar3 = 0;
    goto LAB_14002bc60;
  }
  cVar6 = pauVar5[3][0xf];
  if ((cVar6 == '\x02') || (pauVar5[4][6] != '\0')) {
    iVar4 = *(int *)(pauVar5[2] + 8);
    if (0 < iVar4) {
      lVar9 = *(longlong *)pauVar5[3];
      lVar13 = 0;
      do {
        lVar1 = *(longlong *)(lVar9 + lVar13 * 8);
        if (lVar1 != 0) {
          if (DAT_14011ca28 != 0) {
            iVar4 = (*DAT_14011ca60)(lVar1);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(lVar1);
          lVar9 = *(longlong *)pauVar5[3];
          iVar4 = *(int *)(pauVar5[2] + 8);
        }
        *(undefined8 *)(lVar9 + lVar13 * 8) = 0;
        lVar13 = lVar13 + 1;
      } while (lVar13 < iVar4);
      cVar6 = pauVar5[3][0xf];
    }
    if (cVar6 != '\x02') goto LAB_14002bc0c;
  }
  else {
LAB_14002bc0c:
    (**(code **)(**(longlong **)(*pauVar5 + 8) + 0x80))(*(longlong **)(*pauVar5 + 8),0);
  }
  plVar8 = *(longlong **)pauVar5[1];
  if (*plVar8 != 0) {
    (**(code **)(*plVar8 + 8))(plVar8);
    *plVar8 = 0;
  }
  if (DAT_14011ca28 != 0) {
    iVar4 = (*DAT_14011ca60)(pauVar5);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pauVar5);
LAB_14002bc60:
  piVar2 = *(int **)param_1[9];
  if ((piVar2 != (int *)0x0) && (2 < *piVar2)) {
    local_50 = param_1[0x14];
    *(bool *)((longlong)param_1 + 0x1b) = 0 < local_50;
    pcVar11 = FUN_140026150;
    if (0 < local_50) {
      pcVar11 = FUN_140025ef0;
    }
    pcVar10 = FUN_140025ee0;
    if ((int)param_1[6] == 0) {
      pcVar10 = pcVar11;
    }
    param_1[0x21] = (longlong)pcVar10;
    (**(code **)(piVar2 + 0x14))((undefined8 *)param_1[9],0x12,&local_50);
  }
  return iVar3;
}

