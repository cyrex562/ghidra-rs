
void FUN_1400c6280(undefined8 *param_1,int param_2,undefined8 *param_3,undefined8 param_4)

{
  ushort uVar1;
  double *pdVar2;
  longlong *plVar3;
  uint uVar4;
  int iVar5;
  longlong lVar6;
  byte *pbVar7;
  uint uVar8;
  undefined1 uVar9;
  undefined7 uVar10;
  longlong *plVar11;
  longlong *local_40 [4];
  
  uVar9 = (undefined1)param_4;
  uVar10 = (undefined7)((ulonglong)param_4 >> 8);
  uVar4 = 0;
  if (param_2 == 2) {
    pdVar2 = (double *)param_3[1];
    uVar1 = *(ushort *)(pdVar2 + 1);
    if ((0xaaaaaaaaaaaaaaaaU >> ((ulonglong)uVar1 & 0x3f) & 1) != 0) {
      return;
    }
    if ((uVar1 & 0x24) == 0) {
      if ((uVar1 & 8) == 0) {
        if (((uVar1 & 0x12) == 0) || (pdVar2[2] == 0.0)) {
          uVar4 = 0;
        }
        else {
          lVar6 = FUN_140034180((longlong)pdVar2);
          uVar4 = (uint)lVar6;
        }
      }
      else {
        lVar6 = FUN_140034140(*pdVar2);
        uVar4 = (uint)lVar6;
      }
    }
    else {
      uVar4 = SUB84(*pdVar2,0);
    }
    uVar8 = 0;
    if (0 < (int)uVar4) {
      uVar8 = uVar4;
    }
    uVar4 = 0x1e;
    if ((int)uVar8 < 0x1e) {
      uVar4 = uVar8;
    }
  }
  plVar11 = (longlong *)*param_3;
  uVar1 = *(ushort *)(plVar11 + 1);
  if ((0xaaaaaaaaaaaaaaaaU >> ((ulonglong)uVar1 & 0x3f) & 1) == 0) {
    if ((uVar1 & 8) == 0) {
      if ((uVar1 & 0x24) == 0) {
        if ((uVar1 & 0x12) == 0) {
          plVar11 = (longlong *)0x0;
        }
        else {
          plVar11 = (longlong *)FUN_140033c00((longlong)plVar11);
        }
      }
      else {
        plVar11 = (longlong *)(double)*plVar11;
      }
    }
    else {
      plVar11 = (longlong *)*plVar11;
    }
    if (ABS((double)plVar11) <= 4503599627370496.0) {
      if (uVar4 == 0) {
        plVar11 = (longlong *)
                  (double)(longlong)
                          ((double)plVar11 +
                          *(double *)(&DAT_1400fcd18 + (ulonglong)((double)plVar11 < 0.0) * 8));
      }
      else {
        pbVar7 = (byte *)FUN_140005e30((undefined1 (*) [16])&DAT_140108069,(double)(ulonglong)uVar4,
                                       plVar11,CONCAT71(uVar10,uVar9));
        if (pbVar7 == (byte *)0x0) {
          plVar11 = (longlong *)*param_1;
          if ((*(byte *)((longlong)plVar11 + 9) & 0x24) == 0) {
            *(undefined2 *)(plVar11 + 1) = 1;
          }
          else {
            FUN_140032c20(plVar11);
            plVar11 = (longlong *)*param_1;
          }
          *(undefined4 *)((longlong)param_1 + 0x24) = 7;
          lVar6 = plVar11[5];
          if (*(char *)(lVar6 + 99) != '\0') {
            return;
          }
          if (*(char *)(lVar6 + 100) != '\0') {
            return;
          }
          *(undefined1 *)(lVar6 + 99) = 1;
          if (0 < *(int *)(lVar6 + 0xe4)) {
            *(undefined4 *)(lVar6 + 0x198) = 1;
          }
          *(int *)(lVar6 + 0x1a0) = *(int *)(lVar6 + 0x1a0) + 1;
          *(undefined2 *)(lVar6 + 0x1a4) = 0;
          if (*(longlong *)(lVar6 + 0x160) == 0) {
            return;
          }
          *(undefined4 *)(*(longlong *)(lVar6 + 0x160) + 0x18) = 7;
          return;
        }
        uVar4 = FUN_1400d1d60((longlong)pbVar7);
        FUN_140033c30(pbVar7,(double *)local_40,uVar4 & 0x3fffffff,1);
        if (DAT_14011ca28 != 0) {
          iVar5 = (*DAT_14011ca60)(pbVar7);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(pbVar7);
        plVar11 = local_40[0];
      }
    }
    plVar3 = (longlong *)*param_1;
    if ((*(byte *)((longlong)plVar3 + 9) & 0x24) == 0) {
      *(undefined2 *)(plVar3 + 1) = 1;
    }
    else {
      FUN_140032c20(plVar3);
    }
    if (!NAN((double)plVar11)) {
      *plVar3 = (longlong)plVar11;
      *(undefined2 *)(plVar3 + 1) = 8;
    }
  }
  return;
}

