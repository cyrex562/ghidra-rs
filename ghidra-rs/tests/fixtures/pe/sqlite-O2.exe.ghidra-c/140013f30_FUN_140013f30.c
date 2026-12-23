
uint FUN_140013f30(longlong *param_1,longlong *param_2,uint param_3,ulonglong param_4,
                  undefined8 param_5,undefined8 *param_6,longlong *param_7)

{
  char cVar1;
  undefined8 *puVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  ulonglong uVar6;
  longlong lVar7;
  longlong lVar8;
  char *pcVar9;
  longlong *plVar10;
  
  *param_6 = 0;
  if (param_1 == (longlong *)0x0) {
    pcVar9 = "NULL";
  }
  else {
    cVar1 = *(char *)((longlong)param_1 + 0x6d);
    if (cVar1 != -0x46) {
      if (cVar1 == 'v') {
        if (param_2 == (longlong *)0x0) goto LAB_140013fc2;
        uVar3 = *(uint *)(param_1 + 5);
        if (0 < (int)uVar3) {
          lVar7 = param_1[4];
          if (uVar3 == 1) {
            uVar6 = 0;
          }
          else {
            plVar10 = (longlong *)(lVar7 + 0x28);
            uVar6 = 0;
            do {
              puVar2 = (undefined8 *)plVar10[-4];
              if (puVar2 != (undefined8 *)0x0) {
                *(undefined8 *)(puVar2[1] + 8) = *puVar2;
              }
              puVar2 = (undefined8 *)*plVar10;
              if (puVar2 != (undefined8 *)0x0) {
                *(undefined8 *)(puVar2[1] + 8) = *puVar2;
              }
              uVar6 = uVar6 + 2;
              plVar10 = plVar10 + 8;
            } while ((uVar3 & 0x7ffffffe) != uVar6);
            if ((uVar3 & 1) == 0) goto LAB_140014080;
          }
          puVar2 = *(undefined8 **)(lVar7 + 8 + uVar6 * 0x20);
          if (puVar2 != (undefined8 *)0x0) {
            *(undefined8 *)(puVar2[1] + 8) = *puVar2;
          }
        }
LAB_140014080:
        do {
          uVar3 = FUN_14004e9c0(param_1,param_2,(longlong **)(ulonglong)param_3,
                                (longlong *)(param_4 & 0xffffffff),param_5,param_6,param_7);
        } while (uVar3 == 0x201);
        if (uVar3 == 0x11) {
          if (((int)param_1[9] == 0) && (iVar5 = (int)param_1[5], 0 < iVar5)) {
            lVar8 = 0x18;
            lVar7 = 0;
            do {
              if ((*(byte *)(*(longlong *)(param_1[4] + lVar8) + 0x72) & 8) != 0) {
                FUN_1400437e0(*(longlong *)(param_1[4] + lVar8));
                iVar5 = (int)param_1[5];
              }
              lVar7 = lVar7 + 1;
              lVar8 = lVar8 + 0x20;
            } while (lVar7 < iVar5);
          }
          do {
            uVar3 = FUN_14004e9c0(param_1,param_2,(longlong **)(ulonglong)param_3,
                                  (longlong *)(param_4 & 0xffffffff),param_5,param_6,param_7);
          } while (uVar3 == 0x201);
          if (uVar3 != 0x11) goto LAB_140014144;
          uVar3 = 0x11;
          if (((int)param_1[9] == 0) && (iVar5 = (int)param_1[5], 0 < iVar5)) {
            lVar8 = 0x18;
            lVar7 = 0;
            do {
              if ((*(byte *)(*(longlong *)(param_1[4] + lVar8) + 0x72) & 8) != 0) {
                FUN_1400437e0(*(longlong *)(param_1[4] + lVar8));
                iVar5 = (int)param_1[5];
              }
              uVar3 = 0x11;
              lVar7 = lVar7 + 1;
              lVar8 = lVar8 + 0x20;
            } while (lVar7 < iVar5);
          }
        }
        else {
LAB_140014144:
          if ((uVar3 == 0) && (uVar4 = 0, *(char *)((longlong)param_1 + 99) == '\0'))
          goto LAB_14001415c;
        }
        uVar4 = FUN_1400303b0(param_1,uVar3);
LAB_14001415c:
        *(undefined4 *)(param_1 + 0x52) = 0;
        return uVar4;
      }
      if (cVar1 != 'm') {
        pcVar9 = "invalid";
        goto LAB_140013fb1;
      }
    }
    pcVar9 = "unopened";
  }
LAB_140013fb1:
  FUN_140005f90(0x15,(undefined1 (*) [16])"API call with %s database connection pointer",
                (double)pcVar9,param_4);
LAB_140013fc2:
  FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,0x20786);
  return 0x15;
}

