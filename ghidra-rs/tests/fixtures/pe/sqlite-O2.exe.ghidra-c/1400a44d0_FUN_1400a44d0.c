
longlong * FUN_1400a44d0(undefined8 *param_1,undefined8 param_2,byte *param_3,ulonglong param_4)

{
  short sVar1;
  uint uVar2;
  uint uVar3;
  ulonglong *puVar4;
  char cVar5;
  bool bVar6;
  byte bVar7;
  uint uVar8;
  undefined7 extraout_var;
  undefined7 extraout_var_00;
  longlong *plVar9;
  byte *pbVar10;
  char *pcVar11;
  longlong lVar12;
  longlong *plVar13;
  int iVar14;
  undefined8 *puVar15;
  
  iVar14 = *(int *)(param_1 + 5);
  puVar15 = (undefined8 *)param_1[1];
  bVar7 = *(byte *)((longlong)param_1 + 0x22);
  do {
    sVar1 = *(short *)((longlong)param_1 + (ulonglong)bVar7 * 2 + 0x56);
    uVar2 = *(uint *)((longlong)param_1 + (ulonglong)bVar7 * 4 + 0x28);
    do {
      if (iVar14 < *(int *)((longlong)puVar15 + 0x14)) {
        plVar13 = (longlong *)((longlong)iVar14 * 0x38 + puVar15[4]);
LAB_1400a454e:
        if ((*(uint *)((longlong)plVar13 + 0x1c) == uVar2) && ((int)plVar13[4] == (int)sVar1)) {
          if (sVar1 == -2) {
            for (pbVar10 = *(byte **)(*plVar13 + 0x10); pbVar10 != (byte *)0x0;
                pbVar10 = *(byte **)(*(longlong *)(pbVar10 + 0x20) + 8)) {
              while( true ) {
                if ((*(uint *)(pbVar10 + 4) & 0x41000) == 0) goto LAB_1400a45af;
                if ((*(uint *)(pbVar10 + 4) & 0x40000) != 0) break;
                pbVar10 = *(byte **)(pbVar10 + 0x10);
                if (pbVar10 == (byte *)0x0) goto LAB_1400a45ad;
              }
            }
LAB_1400a45ad:
            pbVar10 = (byte *)0x0;
LAB_1400a45af:
            for (param_3 = (byte *)param_1[3]; param_3 != (byte *)0x0;
                param_3 = *(byte **)(*(longlong *)(param_3 + 0x20) + 8)) {
              while( true ) {
                if ((*(uint *)(param_3 + 4) & 0x41000) == 0) goto LAB_1400a45f1;
                if ((*(uint *)(param_3 + 4) & 0x40000) != 0) break;
                param_3 = *(byte **)(param_3 + 0x10);
                if (param_3 == (byte *)0x0) goto LAB_1400a45ee;
              }
            }
LAB_1400a45ee:
            param_3 = (byte *)0x0;
LAB_1400a45f1:
            param_4 = (ulonglong)uVar2;
            cVar5 = FUN_14007c680((longlong *)0x0,pbVar10,param_3,param_4);
            if ((int)CONCAT71(extraout_var,cVar5) != 0) goto LAB_1400a4540;
          }
          if ((1 < *(byte *)((longlong)param_1 + 0x22)) && ((*(byte *)(*plVar13 + 4) & 1) != 0))
          goto LAB_1400a4540;
          uVar8 = (uint)*(ushort *)((longlong)plVar13 + 0x14);
          if ((*(ushort *)((longlong)plVar13 + 0x14) & 0x800) != 0) {
            bVar7 = *(byte *)((longlong)param_1 + 0x21);
            if (bVar7 < 0xb) {
              for (pcVar11 = *(char **)(*plVar13 + 0x18); pcVar11 != (char *)0x0;
                  pcVar11 = *(char **)(*(longlong *)(pcVar11 + 0x20) + 8)) {
                while( true ) {
                  uVar3 = *(uint *)(pcVar11 + 4);
                  param_3 = (byte *)(ulonglong)uVar3;
                  if ((uVar3 & 0x41000) == 0) {
                    if (((uVar3 & 8) != 0) || (*pcVar11 != -0x5a)) goto LAB_1400a46f6;
                    if ((byte *)(ulonglong)bVar7 == (byte *)0x0) {
                      param_3 = (byte *)0x0;
                      goto LAB_1400a46d2;
                    }
                    param_4 = (ulonglong)*(uint *)(pcVar11 + 0x2c);
                    param_3 = (byte *)0x0;
                    goto LAB_1400a46b9;
                  }
                  if ((uVar3 & 0x40000) != 0) break;
                  pcVar11 = *(char **)(pcVar11 + 0x10);
                  if (pcVar11 == (char *)0x0) goto LAB_1400a46f6;
                }
              }
            }
          }
          goto LAB_1400a46f6;
        }
        goto LAB_1400a4540;
      }
LAB_1400a4510:
      puVar15 = (undefined8 *)puVar15[1];
      iVar14 = 0;
    } while (puVar15 != (undefined8 *)0x0);
    if (*(byte *)((longlong)param_1 + 0x21) <= *(byte *)((longlong)param_1 + 0x22)) {
      return (longlong *)0x0;
    }
    puVar15 = (undefined8 *)*param_1;
    bVar7 = *(byte *)((longlong)param_1 + 0x22) + 1;
    *(byte *)((longlong)param_1 + 0x22) = bVar7;
    iVar14 = 0;
  } while( true );
  while (param_3 = param_3 + 1, (byte *)(ulonglong)bVar7 != param_3) {
LAB_1400a46b9:
    if ((*(uint *)((longlong)param_1 + (longlong)param_3 * 4 + 0x2c) == *(uint *)(pcVar11 + 0x2c))
       && (*(short *)((longlong)param_1 + (longlong)param_3 * 2 + 0x58) ==
           *(short *)(pcVar11 + 0x30))) goto LAB_1400a46d2;
  }
LAB_1400a46d7:
  param_3 = (byte *)(ulonglong)bVar7;
  *(undefined4 *)((longlong)param_1 + (longlong)param_3 * 4 + 0x2c) =
       *(undefined4 *)(pcVar11 + 0x2c);
  *(undefined2 *)((longlong)param_1 + (longlong)param_3 * 2 + 0x58) =
       *(undefined2 *)(pcVar11 + 0x30);
  *(byte *)((longlong)param_1 + 0x21) = bVar7 + 1;
  uVar8 = (uint)*(ushort *)((longlong)plVar13 + 0x14);
LAB_1400a46f6:
  if ((*(uint *)((longlong)param_1 + 0x24) & uVar8) != 0) {
    if (((uVar8 & 0x100) == 0) && (param_1[2] != 0)) {
      puVar4 = *(ulonglong **)*puVar15;
      lVar12 = *plVar13;
      bVar6 = FUN_1400a4840(lVar12,(ulonglong)*(byte *)(param_1 + 4),param_3,param_4);
      if ((int)CONCAT71(extraout_var_00,bVar6) != 0) {
        plVar9 = (longlong *)FUN_140015cd0(puVar4,lVar12);
        if (plVar9 == (longlong *)0x0) {
          plVar9 = *(longlong **)(*puVar4 + 0x10);
        }
        lVar12 = 0;
        do {
          bVar7 = *(byte *)(*plVar9 + lVar12);
          param_4 = (ulonglong)*(byte *)(param_1[2] + lVar12);
          if (bVar7 == *(byte *)(param_1[2] + lVar12)) {
            if ((ulonglong)bVar7 == 0) goto code_r0x0001400a4797;
          }
          else {
            param_3 = (byte *)(ulonglong)(byte)(&DAT_1400fd2b0)[bVar7];
            if ((&DAT_1400fd2b0)[bVar7] != (&DAT_1400fd2b0)[param_4]) break;
          }
          lVar12 = lVar12 + 1;
        } while( true );
      }
    }
    else {
LAB_1400a479b:
      if (((((uVar8 & 0x82) == 0) || (pcVar11 = *(char **)(*plVar13 + 0x18), pcVar11 == (char *)0x0)
           ) || (*pcVar11 != -0x5a)) ||
         ((*(int *)(pcVar11 + 0x2c) != *(int *)((longlong)param_1 + 0x2c) ||
          (*(short *)(pcVar11 + 0x30) != *(short *)(param_1 + 0xb))))) {
        param_1[1] = puVar15;
        *(int *)(param_1 + 5) = iVar14 + 1;
        return plVar13;
      }
    }
  }
LAB_1400a4540:
  iVar14 = iVar14 + 1;
  plVar13 = plVar13 + 7;
  if (*(int *)((longlong)puVar15 + 0x14) <= iVar14) goto LAB_1400a4510;
  goto LAB_1400a454e;
LAB_1400a46d2:
  if ((uint)param_3 == (uint)bVar7) goto LAB_1400a46d7;
  goto LAB_1400a46f6;
code_r0x0001400a4797:
  uVar8 = (uint)*(ushort *)((longlong)plVar13 + 0x14);
  param_3 = (byte *)0x0;
  goto LAB_1400a479b;
}

