
void FUN_1400ca250(longlong *param_1,undefined8 param_2,undefined8 *param_3)

{
  double *pdVar1;
  ulonglong *puVar2;
  undefined8 uVar3;
  double dVar4;
  uint uVar5;
  byte *pbVar6;
  longlong *plVar7;
  undefined8 *puVar8;
  undefined8 *puVar9;
  char *pcVar10;
  int iVar11;
  longlong lVar12;
  char *pcVar13;
  char *pcVar14;
  byte *pbVar15;
  int iVar16;
  undefined *local_1c8 [39];
  longlong local_90;
  longlong *local_40;
  
  pcVar10 = *(char **)(*param_1 + 0x28);
  pdVar1 = (double *)*param_3;
  dVar4 = pdVar1[1];
  if (((ulonglong)dVar4 & 0x24) == 0) {
    if (((ulonglong)dVar4 & 8) == 0) {
      if ((((ulonglong)dVar4 & 0x12) == 0) || (pdVar1[2] == 0.0)) {
        iVar11 = 0;
      }
      else {
        lVar12 = FUN_140034180((longlong)pdVar1);
        iVar11 = (int)lVar12;
      }
    }
    else {
      lVar12 = FUN_140034140(*pdVar1);
      iVar11 = (int)lVar12;
    }
  }
  else {
    iVar11 = *(int *)pdVar1;
  }
  puVar2 = (ulonglong *)param_3[1];
  if (puVar2 != (ulonglong *)0x0) {
    if (((~(uint)puVar2[1] & 0x202) == 0) && (*(char *)((longlong)puVar2 + 10) == '\x01')) {
      pbVar6 = (byte *)puVar2[2];
      goto LAB_1400ca2e3;
    }
    if (((uint)puVar2[1] & 1) == 0) {
      pbVar6 = (byte *)FUN_140033110(puVar2,1);
      goto LAB_1400ca2e3;
    }
  }
  pbVar6 = (byte *)0x0;
LAB_1400ca2e3:
  pdVar1 = (double *)param_3[2];
  dVar4 = pdVar1[1];
  if (((ulonglong)dVar4 & 0x24) == 0) {
    if (((ulonglong)dVar4 & 8) == 0) {
      if ((((ulonglong)dVar4 & 0x12) == 0) || (pdVar1[2] == 0.0)) {
        iVar16 = 0;
      }
      else {
        lVar12 = FUN_140034180((longlong)pdVar1);
        iVar16 = (int)lVar12;
      }
    }
    else {
      lVar12 = FUN_140034140(*pdVar1);
      iVar16 = (int)lVar12;
    }
  }
  else {
    iVar16 = SUB84(*pdVar1,0);
  }
  pcVar14 = *(char **)(*(longlong *)(pcVar10 + 0x20) + (longlong)iVar11 * 0x20);
  uVar3 = *(undefined8 *)(pcVar10 + 0x1f8);
  pcVar10[0x1f8] = '\0';
  pcVar10[0x1f9] = '\0';
  pcVar10[0x1fa] = '\0';
  pcVar10[0x1fb] = '\0';
  pcVar10[0x1fc] = '\0';
  pcVar10[0x1fd] = '\0';
  pcVar10[0x1fe] = '\0';
  pcVar10[0x1ff] = '\0';
  pcVar13 = pcVar10;
  pbVar15 = pbVar6;
  uVar5 = FUN_1400caa60(local_1c8,(longlong)pcVar14,pcVar10,pbVar6,(uint)(iVar11 == 1));
  if (uVar5 == 0) {
    if (((local_90 != 0) && (iVar11 = (int)*(short *)(local_90 + 0x36), iVar11 != 1)) &&
       (iVar16 < iVar11)) {
      lVar12 = *(longlong *)(*(longlong *)(local_90 + 8) + (longlong)iVar16 * 0x18);
      plVar7 = (longlong *)0x0;
      if ((lVar12 != 0) && (local_40 != (longlong *)0x0)) {
        plVar7 = local_40;
        do {
          if (*plVar7 == lVar12) goto LAB_1400ca3d0;
          plVar7 = (longlong *)plVar7[3];
        } while (plVar7 != (longlong *)0x0);
        plVar7 = (longlong *)0x0;
      }
LAB_1400ca3d0:
      if (iVar16 < iVar11 + -1) {
        lVar12 = *local_40;
        while (lVar12 != *(longlong *)(*(longlong *)(local_90 + 8) + (longlong)iVar16 * 0x18 + 0x18)
              ) {
          local_40 = (longlong *)local_40[3];
          lVar12 = *local_40;
        }
      }
      else {
        pcVar14 = (char *)plVar7[1];
        while ((*pcVar14 != '\0' && (*pcVar14 != ','))) {
          pcVar14 = pcVar14 + -1;
          plVar7[1] = (longlong)pcVar14;
        }
      }
      puVar8 = (undefined8 *)FUN_140011980();
      lVar12 = 0xffffffff;
      plVar7 = (longlong *)CONCAT71((int7)((ulonglong)pbVar6 >> 8),1);
      puVar9 = puVar8;
      FUN_14000d700(param_1,puVar8,-1,'\x01',(undefined *)0xffffffffffffffff);
      if (puVar8 != (undefined8 *)0x0) {
        if (DAT_14011ca28 != 0) {
          iVar11 = (*DAT_14011ca60)(puVar8);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar8);
      }
      FUN_1400cbc60((longlong *)local_1c8,puVar9,lVar12,plVar7);
      *(undefined8 *)(pcVar10 + 0x1f8) = uVar3;
      return;
    }
    pcVar14 = "%s at line %d of [%.10s]";
    pcVar13 = "database corruption";
    uVar5 = 0xb;
    pbVar15 = (byte *)0x1adcf;
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x1adcf)
    ;
  }
  FUN_1400cbc60((longlong *)local_1c8,pcVar14,(longlong)pcVar13,(longlong *)pbVar15);
  *(undefined8 *)(pcVar10 + 0x1f8) = uVar3;
  *(uint *)((longlong)param_1 + 0x24) = uVar5;
  if ((*(byte *)((longlong *)*param_1 + 1) & 1) != 0) {
    if (uVar5 == 2) {
      pcVar10 = "unknown error";
    }
    else {
      pcVar10 = (&PTR_s_not_an_error_1401084f0)[uVar5];
    }
    FUN_14000d980((longlong *)*param_1,(undefined8 *)pcVar10,-1,'\x01',(undefined *)0x0);
  }
  return;
}

