
uint FUN_140014df0(longlong *param_1,byte *param_2,undefined8 param_3,byte *param_4)

{
  int *piVar1;
  undefined1 uVar2;
  undefined2 uVar3;
  longlong *plVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong *puVar7;
  bool bVar8;
  int iVar9;
  uint uVar10;
  undefined7 extraout_var;
  ulonglong *puVar11;
  byte *pbVar12;
  uint uVar13;
  byte **ppbVar14;
  longlong *local_1d0;
  undefined1 local_1c8 [8];
  longlong *local_1c0;
  undefined4 local_118;
  undefined1 local_c4;
  ulonglong *local_98;
  byte *local_40;
  
  local_40 = (byte *)0x0;
  plVar4 = (longlong *)param_1[0x47];
  if ((plVar4 == (longlong *)0x0) || ((int)plVar4[3] != 0)) {
    *(undefined4 *)(param_1 + 10) = 0x15;
    FUN_140020a40(param_1,0x15);
    FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,0x23770
                 );
    return 0x15;
  }
  lVar5 = plVar4[1];
  FUN_1400d1de0((undefined1 (*) [16])local_1c8,0,0x188);
  local_c4 = 1;
  uVar2 = *(undefined1 *)((longlong)param_1 + 0xc5);
  *(undefined1 *)((longlong)param_1 + 0xc5) = 0;
  local_118 = 1;
  ppbVar14 = &local_40;
  local_1d0 = param_1;
  bVar8 = FUN_140015100((undefined **)&local_1d0,param_2,(double *)ppbVar14);
  pbVar12 = local_40;
  puVar7 = local_98;
  if (((local_98 == (ulonglong *)0x0 || (int)CONCAT71(extraout_var,bVar8) != 0) ||
      (*(char *)((longlong)param_1 + 99) != '\0')) || (*(char *)((longlong)local_98 + 0x3f) != '\0')
     ) {
    ppbVar14 = (byte **)&DAT_1400fd3c2;
    if (local_40 == (byte *)0x0) {
      ppbVar14 = (byte **)0x0;
    }
    uVar13 = 1;
    param_2 = (byte *)0x1;
    param_4 = local_40;
    FUN_14000a390(param_1,1,(longlong)ppbVar14);
    if (pbVar12 != (byte *)0x0) {
      if (param_1[0x60] == 0) {
        if (pbVar12 < (byte *)param_1[0x3e]) {
          if (pbVar12 < (byte *)param_1[0x3c]) {
            if (pbVar12 < (byte *)param_1[0x3d]) goto LAB_140014f67;
            *(longlong *)pbVar12 = param_1[0x39];
            param_1[0x39] = (longlong)pbVar12;
          }
          else {
            *(longlong *)pbVar12 = param_1[0x3b];
            param_1[0x3b] = (longlong)pbVar12;
          }
        }
        else {
LAB_140014f67:
          if (DAT_14011ca28 != 0) {
            iVar9 = (*DAT_14011ca60)(pbVar12);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar9;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(pbVar12);
        }
      }
      else {
        FUN_14001cf80((longlong)param_1,(ulonglong)pbVar12);
        param_2 = pbVar12;
      }
    }
  }
  else {
    uVar13 = 0;
    if (*(longlong *)(lVar5 + 8) == 0) {
      *(ulonglong *)(lVar5 + 8) = local_98[1];
      param_2 = (byte *)local_98[10];
      if (param_2 != (byte *)0x0) {
        FUN_140055d40((longlong)param_1,(int *)param_2);
      }
      uVar3 = *(undefined2 *)((longlong)puVar7 + 0x36);
      *(undefined2 *)(lVar5 + 0x36) = uVar3;
      *(undefined2 *)(lVar5 + 0x38) = uVar3;
      *(uint *)(lVar5 + 0x30) = *(uint *)(lVar5 + 0x30) | (uint)puVar7[6] & 0x280;
      *(undefined2 *)((longlong)puVar7 + 0x36) = 0;
      puVar7[1] = 0;
      uVar13 = 0;
      if (((puVar7[6] & 0x80) != 0) && (*(longlong *)(**(longlong **)(*plVar4 + 8) + 0x68) != 0)) {
        puVar11 = puVar7 + 2;
        do {
          uVar6 = *puVar11;
          puVar11 = (ulonglong *)(uVar6 + 0x28);
        } while ((*(uint *)(uVar6 + 100) & 3) != 2);
        uVar13 = (uint)(*(short *)(uVar6 + 0x5e) != 1);
        param_2 = (byte *)0x2;
      }
      uVar6 = puVar7[2];
      if (uVar6 != 0) {
        *(ulonglong *)(lVar5 + 0x10) = uVar6;
        puVar7[2] = 0;
        *(longlong *)(uVar6 + 0x18) = lVar5;
      }
    }
    *(undefined4 *)(plVar4 + 3) = 1;
  }
  local_c4 = 0;
  if (local_1c0 != (longlong *)0x0) {
    if ((*(int *)((longlong)local_1c0 + 0x24) == 0x319c2973) ||
       (*(int *)((longlong)local_1c0 + 0x24) == 0x2df20da3)) {
      FUN_14000ce70(local_1c0,param_2,(longlong)ppbVar14,(longlong *)param_4);
    }
    FUN_1400302c0(local_1c0);
  }
  if (local_98 != (ulonglong *)0x0) {
    if (param_1[0x60] == 0) {
      piVar1 = (int *)((longlong)local_98 + 0x2c);
      *piVar1 = *piVar1 + -1;
      if (*piVar1 != 0) goto LAB_1400150cd;
    }
    FUN_140054e50((longlong)param_1,local_98);
  }
LAB_1400150cd:
  FUN_1400123c0((longlong *)&local_1d0);
  *(undefined1 *)((longlong)param_1 + 0xc5) = uVar2;
  if ((uVar13 != 0) || (uVar10 = 0, *(char *)((longlong)param_1 + 99) != '\0')) {
    uVar10 = FUN_1400303b0(param_1,uVar13);
  }
  return uVar10;
}

