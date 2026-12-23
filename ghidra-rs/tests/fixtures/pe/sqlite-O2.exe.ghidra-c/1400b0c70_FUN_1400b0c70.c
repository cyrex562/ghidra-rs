
ulonglong FUN_1400b0c70(ulonglong *param_1,undefined8 *param_2,int param_3,ushort param_4,
                       int param_5,char *param_6,int *param_7,int *param_8)

{
  undefined4 uVar1;
  int iVar2;
  ulonglong uVar3;
  longlong lVar4;
  longlong lVar5;
  int *piVar6;
  longlong *plVar7;
  ulonglong uVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  longlong lVar12;
  
  if (*(char *)((longlong)param_2 + 0x3f) == '\x01') {
    *param_8 = -999;
    *param_7 = -999;
    uVar8 = 0;
  }
  else {
    uVar8 = *param_1;
    if (param_2[0xc] == 0) {
      iVar11 = -0x8000;
    }
    else {
      plVar7 = (longlong *)(*(longlong *)(uVar8 + 0x20) + 0x18);
      iVar11 = -1;
      do {
        iVar11 = iVar11 + 1;
        lVar12 = *plVar7;
        plVar7 = plVar7 + 4;
      } while (lVar12 != param_2[0xc]);
    }
    if (param_5 < 0) {
      param_5 = *(int *)((longlong)param_1 + 0x34);
    }
    uVar3 = param_1[2];
    if (param_7 != (int *)0x0) {
      *param_7 = param_5;
    }
    if (((*(byte *)(param_2 + 6) & 0x80) == 0) && ((param_6 == (char *)0x0 || (*param_6 != '\0'))))
    {
      FUN_1400741f0(param_1,param_5,iVar11,param_2,param_3);
    }
    else if ((iVar11 != 1) &&
            (*(char *)(*(longlong *)(*(longlong *)(uVar8 + 0x20) + 8 + (longlong)iVar11 * 0x20) +
                      0x11) != '\0')) {
      FUN_1400745f0((longlong *)param_1,iVar11,*(int *)(param_2 + 5),param_3 == 0x65,*param_2);
    }
    iVar9 = param_5 + 1;
    if (param_8 != (int *)0x0) {
      *param_8 = iVar9;
    }
    lVar12 = param_2[2];
    if (lVar12 == 0) {
      uVar8 = 0;
      if (iVar9 <= *(int *)((longlong)param_1 + 0x34)) goto LAB_1400b0fd3;
    }
    else {
      uVar8 = 0;
      do {
        iVar10 = iVar9 + (int)uVar8;
        if ((*(uint *)(lVar12 + 100) & 3) == 2) {
          param_4 = param_4 & 0xff;
          if ((*(uint *)(param_2 + 6) & 0x80) != 0) {
            param_4 = 0;
          }
          if ((param_7 != (int *)0x0) && ((*(uint *)(param_2 + 6) & 0x80) != 0)) {
            *param_7 = iVar10;
            param_4 = 0;
          }
        }
        if ((param_6 == (char *)0x0) || (param_6[uVar8 + 1] != '\0')) {
          uVar1 = *(undefined4 *)(lVar12 + 0x58);
          iVar2 = *(int *)(uVar3 + 0x98);
          lVar5 = (longlong)iVar2;
          if (iVar2 < *(int *)(uVar3 + 0x9c)) {
            *(int *)(uVar3 + 0x98) = iVar2 + 1;
            lVar4 = *(longlong *)(uVar3 + 0x90);
            *(char *)(lVar4 + lVar5 * 0x18) = (char)param_3;
            *(undefined2 *)(lVar4 + 2 + lVar5 * 0x18) = 0;
            *(int *)(lVar4 + 4 + lVar5 * 0x18) = iVar10;
            *(undefined4 *)(lVar4 + 8 + lVar5 * 0x18) = uVar1;
            *(int *)(lVar4 + 0xc + lVar5 * 0x18) = iVar11;
            *(undefined8 *)(lVar4 + 0x10 + lVar5 * 0x18) = 0;
            *(undefined1 *)(lVar4 + 1 + lVar5 * 0x18) = 0;
          }
          else {
            FUN_1400535b0(uVar3,(char)param_3,iVar10,uVar1,iVar11);
          }
          plVar7 = (longlong *)param_1[2];
          piVar6 = FUN_140074710(param_1,lVar12);
          if (piVar6 != (int *)0x0) {
            if (*(char *)(*plVar7 + 99) == '\0') {
              lVar5 = plVar7[0x12];
              lVar4 = plVar7[0x13];
              *(undefined1 *)(lVar5 + -0x17 + (longlong)(int)lVar4 * 0x18) = 0xf7;
              *(int **)(lVar5 + -8 + (longlong)(int)lVar4 * 0x18) = piVar6;
            }
            else if ((*(longlong *)(*plVar7 + 0x300) == 0) && (*piVar6 = *piVar6 + -1, *piVar6 == 0)
                    ) {
              lVar5 = *(longlong *)(piVar6 + 4);
              if (lVar5 == 0) {
LAB_1400b0f65:
                if (DAT_14011ca28 != 0) {
                  iVar10 = (*DAT_14011ca60)(piVar6);
                  DAT_14011e7a0 = DAT_14011e7a0 - iVar10;
                  DAT_14011e7e8 = DAT_14011e7e8 + -1;
                }
                (*DAT_14011ca50)(piVar6);
              }
              else if (*(longlong *)(lVar5 + 0x300) == 0) {
                if (*(int **)(lVar5 + 0x1f0) <= piVar6) goto LAB_1400b0f65;
                if (piVar6 < *(int **)(lVar5 + 0x1e0)) {
                  if (piVar6 < *(int **)(lVar5 + 0x1e8)) goto LAB_1400b0f65;
                  *(undefined8 *)piVar6 = *(undefined8 *)(lVar5 + 0x1c8);
                  *(int **)(lVar5 + 0x1c8) = piVar6;
                }
                else {
                  *(undefined8 *)piVar6 = *(undefined8 *)(lVar5 + 0x1d8);
                  *(int **)(lVar5 + 0x1d8) = piVar6;
                }
              }
              else {
                FUN_14001cf80(lVar5,(ulonglong)piVar6);
              }
            }
          }
          if (0 < (longlong)*(int *)(uVar3 + 0x98)) {
            *(ushort *)
             (*(longlong *)(uVar3 + 0x90) + -0x16 + (longlong)*(int *)(uVar3 + 0x98) * 0x18) =
                 param_4 & 0xff;
          }
        }
        uVar8 = uVar8 + 1;
        lVar12 = *(longlong *)(lVar12 + 0x28);
      } while (lVar12 != 0);
      iVar9 = iVar9 + (int)uVar8;
      if (iVar9 <= *(int *)((longlong)param_1 + 0x34)) goto LAB_1400b0fd3;
    }
    *(int *)((longlong)param_1 + 0x34) = iVar9;
  }
LAB_1400b0fd3:
  return uVar8 & 0xffffffff;
}

