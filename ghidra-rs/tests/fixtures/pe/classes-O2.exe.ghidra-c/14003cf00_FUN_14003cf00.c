
longlong FUN_14003cf00(longlong *param_1,undefined1 *param_2,undefined1 *param_3,
                      undefined1 **param_4)

{
  byte bVar1;
  char *pcVar2;
  bool bVar3;
  undefined8 uVar4;
  byte *pbVar5;
  longlong *plVar6;
  byte *pbVar7;
  longlong *plVar8;
  longlong lVar9;
  longlong lVar10;
  undefined8 *puVar11;
  longlong *plVar12;
  undefined1 **ppuVar13;
  byte *pbVar14;
  longlong lVar15;
  longlong *plVar16;
  undefined1 *puVar17;
  undefined1 uVar18;
  undefined1 uVar19;
  undefined **ppuVar20;
  ulonglong uVar21;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined1 *local_68;
  undefined1 *local_60;
  undefined1 **local_58;
  undefined1 *local_50;
  undefined1 local_41;
  
  puVar17 = param_3;
  local_60 = param_3;
  local_58 = param_4;
  uVar4 = FUN_14003b6f0(param_1,(longlong *)&local_58,(ulonglong)param_3,param_4);
  if ((char)uVar4 != '\0') goto LAB_14003cf33;
  pbVar5 = (byte *)*param_1;
  pbVar14 = (byte *)param_1[1];
  if (param_3 == (undefined1 *)0x0) {
LAB_14003cf61:
    bVar3 = false;
joined_r0x00014003cf67:
    if ((pbVar5 != pbVar14) && (*pbVar5 == 0x4c)) {
      pbVar5 = pbVar5 + 1;
      *param_1 = (longlong)pbVar5;
    }
    if (pbVar14 == pbVar5) goto LAB_14003d04f;
    bVar1 = *pbVar5;
    puVar17 = (undefined1 *)(ulonglong)bVar1;
    if ('0' < (char)bVar1) {
      if (bVar1 < 0x3a) {
        plVar6 = (longlong *)FUN_14003bb60(param_1);
      }
      else {
        if (bVar1 != 0x55) goto LAB_14003cfbc;
        plVar6 = (longlong *)FUN_1400436e0(param_1,(longlong)param_2,0x55,param_4);
      }
      goto LAB_14003d05a;
    }
LAB_14003cfbc:
    if (((ulonglong)((longlong)pbVar14 - (longlong)pbVar5) < 2) || (*(short *)pbVar5 != 0x4344)) {
      if (1 < (byte)(*pbVar5 + 0xbd)) goto LAB_14003d04f;
      if (param_3 == (undefined1 *)0x0) {
        return 0;
      }
      if (local_58 != (undefined1 **)0x0) {
        return 0;
      }
      if (param_3[8] == '0') {
        local_50 = param_3;
        param_3 = (undefined1 *)
                  FUN_140049990((longlong)param_1,(longlong *)&local_50,puVar17,param_4);
        pbVar5 = (byte *)*param_1;
        pbVar14 = (byte *)param_1[1];
        local_60 = param_3;
      }
      if (pbVar5 != pbVar14) {
        if (*pbVar5 == 0x43) {
          pbVar7 = pbVar5 + 1;
          *param_1 = (longlong)pbVar7;
          if ((pbVar7 == pbVar14) || (*pbVar7 != 0x49)) {
            puVar17 = (undefined1 *)0x0;
          }
          else {
            pbVar7 = pbVar5 + 2;
            *param_1 = (longlong)pbVar7;
            puVar17 = (undefined1 *)CONCAT71((int7)((ulonglong)puVar17 >> 8),1);
          }
          if ((pbVar14 == pbVar7) || (4 < (byte)(*pbVar7 - 0x31))) goto LAB_14003cf33;
          local_50 = (undefined1 *)CONCAT44(local_50._4_4_,*pbVar7 - 0x30);
          *param_1 = (longlong)(pbVar7 + 1);
          if (param_2 != (undefined1 *)0x0) {
            *param_2 = 1;
          }
          if (((char)puVar17 != '\0') &&
             (ppuVar13 = FUN_140039d10(param_1,param_2,puVar17,param_4),
             ppuVar13 == (undefined1 **)0x0)) {
            plVar6 = (longlong *)0x0;
            goto LAB_14003d05a;
          }
          local_41 = 0;
        }
        else {
          if ((ulonglong)((longlong)pbVar14 - (longlong)pbVar5) < 2) {
            return 0;
          }
          if (*pbVar5 != 0x44) {
            return 0;
          }
          bVar1 = pbVar5[1];
          if (0x35 < (ulonglong)bVar1) {
            return 0;
          }
          if ((0x37000000000000U >> ((ulonglong)bVar1 & 0x3f) & 1) == 0) {
            return 0;
          }
          local_50 = (undefined1 *)CONCAT44(local_50._4_4_,bVar1 - 0x30);
          *param_1 = (longlong)(pbVar5 + 2);
          if (param_2 != (undefined1 *)0x0) {
            *param_2 = 1;
          }
          local_41 = 1;
        }
        puVar17 = &local_41;
        param_4 = &local_50;
        plVar6 = (longlong *)
                 FUN_140049a40((longlong)param_1,&local_60,puVar17,(undefined4 *)param_4);
        goto LAB_14003d05a;
      }
    }
    else {
      *param_1 = (longlong)(pbVar5 + 2);
      lVar9 = param_1[3];
      lVar15 = param_1[2];
      lVar10 = FUN_14003bb60(param_1);
      if (lVar10 != 0) {
        local_68 = (undefined1 *)(lVar9 - lVar15 >> 3);
        do {
          plVar6 = (longlong *)param_1[3];
          if (plVar6 == (longlong *)param_1[4]) {
            plVar16 = (longlong *)param_1[2];
            uVar21 = (longlong)plVar6 - (longlong)plVar16;
            if (plVar16 == param_1 + 5) {
              puVar11 = malloc(uVar21 * 2);
              if (puVar11 == (undefined8 *)0x0) goto LAB_14003d436;
              FUN_14000ff70(puVar11,plVar16,uVar21);
              param_1[2] = (longlong)puVar11;
            }
            else {
              puVar11 = realloc(plVar16,uVar21 * 2);
              param_1[2] = (longlong)puVar11;
              if (puVar11 == (undefined8 *)0x0) {
LAB_14003d436:
                    /* WARNING: Subroutine does not return */
                abort();
              }
            }
            plVar6 = (longlong *)((longlong)puVar11 + uVar21);
            param_1[4] = (longlong)(puVar11 + ((longlong)uVar21 >> 2));
          }
          param_1[3] = (longlong)(plVar6 + 1);
          *plVar6 = lVar10;
          pcVar2 = (char *)*param_1;
          if ((pcVar2 != (char *)param_1[1]) && (*pcVar2 == 'E')) {
            *param_1 = (longlong)(pcVar2 + 1);
            plVar16 = param_1;
            puVar17 = local_68;
            FUN_14003a920(&local_78,(longlong)param_1,(longlong)local_68,param_4);
            plVar6 = (longlong *)param_1[0x266];
            lVar9 = plVar6[1];
            plVar12 = plVar6;
            if (lVar9 - 0xfd0U < 0xfffffffffffff010) {
              uVar4 = 0x1000;
              plVar12 = malloc(0x1000);
              if (plVar12 == (longlong *)0x0) goto LAB_14003d431;
              *plVar12 = (longlong)plVar6;
              plVar12[1] = 0;
              param_1[0x266] = (longlong)plVar12;
              lVar9 = 0;
            }
            plVar12[1] = lVar9 + 0x20;
            plVar6 = (longlong *)((longlong)plVar12 + lVar9 + 0x10);
            *(undefined2 *)((longlong)plVar12 + lVar9 + 0x18) = 0x4035;
            *(byte *)((longlong)plVar12 + lVar9 + 0x1a) =
                 *(byte *)((longlong)plVar12 + lVar9 + 0x1a) & 0xf0 | 5;
            *(undefined ***)((longlong)plVar12 + lVar9 + 0x10) = &PTR_FUN_140063ba0;
            puVar11 = (undefined8 *)((longlong)plVar12 + lVar9 + 0x20);
            *puVar11 = local_78;
            puVar11[1] = uStack_70;
            goto LAB_14003d05a;
          }
          lVar10 = FUN_14003bb60(param_1);
          if (lVar10 == 0) {
            return 0;
          }
        } while( true );
      }
    }
LAB_14003cf33:
    lVar9 = 0;
  }
  else {
    if (pbVar5 != pbVar14) {
      if (*pbVar5 != 0x46) goto LAB_14003cf61;
      pbVar5 = pbVar5 + 1;
      *param_1 = (longlong)pbVar5;
      bVar3 = true;
      goto joined_r0x00014003cf67;
    }
    bVar3 = false;
LAB_14003d04f:
    plVar6 = (longlong *)FUN_140048a40(param_1,param_2,puVar17,(undefined1 *)param_4);
LAB_14003d05a:
    ppuVar13 = local_58;
    if (local_58 == (undefined1 **)0x0 || plVar6 == (longlong *)0x0) {
      if (plVar6 == (longlong *)0x0) goto LAB_14003cf33;
    }
    else {
      plVar12 = (longlong *)param_1[0x266];
      lVar9 = plVar12[1];
      plVar16 = (longlong *)(lVar9 - 0xfd0);
      plVar8 = plVar12;
      if (plVar16 < (longlong *)0xfffffffffffff010) {
        uVar4 = 0x1000;
        plVar8 = malloc(0x1000);
        if (plVar8 == (longlong *)0x0) goto LAB_14003d431;
        *plVar8 = (longlong)plVar12;
        plVar8[1] = 0;
        param_1[0x266] = (longlong)plVar8;
        lVar9 = 0;
      }
      plVar8[1] = lVar9 + 0x20;
      *(undefined2 *)((longlong)plVar8 + lVar9 + 0x18) = 0x401c;
      *(byte *)((longlong)plVar8 + lVar9 + 0x1a) =
           *(byte *)((longlong)plVar8 + lVar9 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar8 + lVar9 + 0x10) = &PTR_FUN_140063d08;
      *(undefined1 ***)((longlong)plVar8 + lVar9 + 0x20) = ppuVar13;
      *(longlong **)((longlong)plVar8 + lVar9 + 0x28) = plVar6;
      plVar6 = (longlong *)((longlong)plVar8 + lVar9 + 0x10);
    }
    lVar9 = FUN_140049110(param_1,(longlong)plVar6);
    if (bVar3 && lVar9 != 0) {
      plVar12 = (longlong *)param_1[0x266];
      lVar15 = plVar12[1];
      ppuVar20 = &PTR_FUN_140063db8;
      uVar19 = 0x19;
      uVar18 = 0x19;
    }
    else {
      if (param_3 == (undefined1 *)0x0 || lVar9 == 0) {
        return lVar9;
      }
      plVar12 = (longlong *)param_1[0x266];
      lVar15 = plVar12[1];
      ppuVar20 = &PTR_FUN_140063e78;
      uVar19 = 0x18;
      uVar18 = 0x18;
    }
    if (lVar15 - 0xfd0U < 0xfffffffffffff010) {
      uVar4 = 0x1000;
      plVar8 = malloc(0x1000);
      plVar16 = plVar6;
      if (plVar8 == (longlong *)0x0) {
LAB_14003d431:
                    /* WARNING: Subroutine does not return */
        FUN_1400030f0(uVar4,plVar16,puVar17,param_4);
      }
      *plVar8 = (longlong)plVar12;
      plVar8[1] = 0;
      param_1[0x266] = (longlong)plVar8;
      lVar15 = 0;
      plVar12 = plVar8;
      uVar18 = uVar19;
    }
    plVar12[1] = lVar15 + 0x20;
    *(undefined1 *)((longlong)plVar12 + lVar15 + 0x18) = uVar18;
    *(undefined1 *)((longlong)plVar12 + lVar15 + 0x19) = 0x40;
    *(byte *)((longlong)plVar12 + lVar15 + 0x1a) =
         *(byte *)((longlong)plVar12 + lVar15 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar12 + lVar15 + 0x10) = ppuVar20;
    *(undefined1 **)((longlong)plVar12 + lVar15 + 0x20) = param_3;
    *(longlong *)((longlong)plVar12 + lVar15 + 0x28) = lVar9;
    lVar9 = (longlong)plVar12 + lVar15 + 0x10;
  }
  return lVar9;
}

