
uint FUN_140014620(longlong *param_1,double *param_2,longlong *param_3,undefined4 *param_4,
                  undefined4 *param_5,longlong *param_6)

{
  ulonglong uVar1;
  longlong lVar2;
  ulonglong *puVar3;
  double dVar4;
  uint uVar5;
  int iVar6;
  undefined8 uVar7;
  undefined8 *puVar8;
  ulonglong *puVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  code *pcVar12;
  ulonglong **ppuVar13;
  ulonglong *local_68;
  double local_60;
  undefined8 local_58;
  undefined8 uStack_50;
  uint local_48;
  
  *param_3 = 0;
  if (param_5 != (undefined4 *)0x0) {
    *param_5 = 0;
  }
  if (param_4 != (undefined4 *)0x0) {
    *param_4 = 0;
  }
  if (param_6 != (longlong *)0x0) {
    *param_6 = 0;
  }
  local_60 = 0.0;
  local_58 = 0x14;
  uStack_50 = 0x100000000;
  local_48 = 0;
  uVar7 = FUN_1400020d0(param_1,param_2,param_3,(longlong)param_4);
  if (((int)uVar7 == 0) &&
     (local_68 = (ulonglong *)FUN_140002c10(0xa0), local_68 != (ulonglong *)0x0)) {
    *local_68 = 0;
    pcVar12 = FUN_1400149f0;
    ppuVar13 = &local_68;
    uVar5 = FUN_1400134a0(param_1,param_2,(double *)FUN_1400149f0,(double *)ppuVar13,param_6);
    dVar4 = local_60;
    puVar9 = local_68;
    uVar11 = (ulonglong)uStack_50._4_4_;
    *local_68 = uVar11;
    if ((char)uVar5 == '\x04') {
      if (1 < (int)uStack_50._4_4_) {
        uVar10 = 1;
        do {
          uVar1 = puVar9[uVar10];
          if (uVar1 != 0) {
            if (DAT_14011ca28 != 0) {
              iVar6 = (*DAT_14011ca60)(uVar1);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(uVar1);
          }
          uVar10 = uVar10 + 1;
        } while (uVar11 != uVar10);
      }
      if (DAT_14011ca28 != 0) {
        iVar6 = (*DAT_14011ca60)(puVar9);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar9);
      if (local_60 != 0.0) {
        if (param_6 != (longlong *)0x0) {
          lVar2 = *param_6;
          if (lVar2 != 0) {
            if (DAT_14011ca28 != 0) {
              iVar6 = (*DAT_14011ca60)(lVar2);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(lVar2);
          }
          puVar8 = FUN_140005e30((undefined1 (*) [16])&DAT_1400fd3c2,local_60,(longlong *)pcVar12,
                                 (longlong)ppuVar13);
          *param_6 = (longlong)puVar8;
          if (local_60 == 0.0) goto LAB_1400148c7;
        }
        dVar4 = local_60;
        if (DAT_14011ca28 != 0) {
          iVar6 = (*DAT_14011ca60)(local_60);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(dVar4);
      }
LAB_1400148c7:
      *(uint *)(param_1 + 10) = local_48;
      return local_48;
    }
    if (local_60 != 0.0) {
      if (DAT_14011ca28 != 0) {
        iVar6 = (*DAT_14011ca60)(local_60);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(dVar4);
    }
    puVar9 = local_68;
    if (uVar5 != 0) {
      uVar11 = *local_68;
      if (1 < (int)(uint)uVar11) {
        uVar10 = 1;
        do {
          uVar1 = puVar9[uVar10];
          if (uVar1 != 0) {
            if (DAT_14011ca28 != 0) {
              iVar6 = (*DAT_14011ca60)(uVar1);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(uVar1);
          }
          uVar10 = uVar10 + 1;
        } while (((uint)uVar11 & 0x7fffffff) != uVar10);
      }
      if (DAT_14011ca28 != 0) {
        iVar6 = (*DAT_14011ca60)(puVar9);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar9);
      return uVar5;
    }
    if (((uint)local_58 <= uStack_50._4_4_) ||
       (puVar9 = (ulonglong *)FUN_140002de0((longlong)local_68,(ulonglong)uStack_50._4_4_ << 3),
       puVar3 = local_68, puVar9 != (ulonglong *)0x0)) {
      *param_3 = (longlong)(puVar9 + 1);
      if (param_5 != (undefined4 *)0x0) {
        *param_5 = (undefined4)uStack_50;
      }
      if (param_4 == (undefined4 *)0x0) {
        return 0;
      }
      *param_4 = local_58._4_4_;
      return 0;
    }
    uVar11 = *local_68;
    if (1 < (int)(uint)uVar11) {
      uVar10 = 1;
      do {
        uVar1 = puVar3[uVar10];
        if (uVar1 != 0) {
          if (DAT_14011ca28 != 0) {
            iVar6 = (*DAT_14011ca60)(uVar1);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(uVar1);
        }
        uVar10 = uVar10 + 1;
      } while (((uint)uVar11 & 0x7fffffff) != uVar10);
    }
    if (DAT_14011ca28 != 0) {
      iVar6 = (*DAT_14011ca60)(puVar3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(puVar3);
    *(undefined4 *)(param_1 + 10) = 7;
  }
  else {
    *(undefined4 *)(param_1 + 10) = 7;
  }
  return 7;
}

