
void quoteFunc(long *param_1,undefined8 param_2,long *param_3)

{
  char cVar1;
  byte bVar2;
  ushort uVar3;
  ushort uVar4;
  int iVar5;
  byte *pbVar6;
  undefined2 *puVar7;
  char *pcVar8;
  int iVar9;
  code *pcVar10;
  int *piVar11;
  long lVar12;
  long lVar13;
  undefined1 *puVar14;
  double *pdVar15;
  double *pdVar16;
  char *pcVar17;
  ulong uVar18;
  double dVar19;
  double dVar20;
  undefined1 auStack_72 [50];
  double local_38;
  
  pdVar16 = (double *)*param_3;
  uVar3 = *(ushort *)(pdVar16 + 1);
  bVar2 = sqlite3_value_type_aType[(ulong)uVar3 & 0x3f];
  if (bVar2 < 3) {
    if (bVar2 == 1) {
      pdVar15 = (double *)*param_1;
      if (((ulong)pdVar15[1] & 0x2400) != 0) {
        vdbeMemClearExternAndSetNull(pdVar15);
      }
      dVar19 = *pdVar16;
      dVar20 = pdVar16[2];
      pdVar15[1] = pdVar16[1];
      *pdVar15 = dVar19;
      uVar4 = *(ushort *)(pdVar15 + 1);
      pdVar15[2] = dVar20;
      uVar3 = uVar4 & 0xfbff;
      *(ushort *)(pdVar15 + 1) = uVar3;
      if (((uVar4 & 0x12) == 0) || ((*(ushort *)(pdVar16 + 1) >> 0xb & 1) != 0)) {
        return;
      }
      *(ushort *)(pdVar15 + 1) = uVar3 | 0x1000;
      sqlite3VdbeMemMakeWriteable(pdVar15);
      return;
    }
    if (bVar2 == 2) {
      if ((uVar3 >> 3 & 1) == 0) {
        if ((uVar3 & 0x24) == 0) {
          if ((uVar3 & 0x12) == 0) {
            dVar20 = 0.0;
          }
          else {
            dVar20 = (double)memRealValue(pdVar16);
          }
        }
        else {
          dVar20 = (double)(long)*pdVar16;
        }
      }
      else {
        dVar20 = *pdVar16;
      }
      sqlite3_snprintf(dVar20,0x32,auStack_72,"%!.15g");
      sqlite3AtoF(auStack_72,&local_38,0x14,1);
      if (dVar20 != local_38) {
        sqlite3_snprintf(dVar20,0x32,auStack_72,&DAT_01003891);
      }
      setResultStrOrError(param_1,auStack_72,0xffffffff,1,0xffffffffffffffff);
      return;
    }
  }
  else {
    if (bVar2 == 3) {
      if ((((uVar3 ^ 0xffff) & 0x202) == 0) && (*(char *)((long)pdVar16 + 10) == '\x01')) {
        pcVar17 = (char *)pdVar16[2];
      }
      else {
        if ((uVar3 & 1) != 0) {
          return;
        }
        pcVar17 = (char *)valueToText(pdVar16,1);
      }
      if (pcVar17 == (char *)0x0) {
        return;
      }
      lVar12 = 0;
      lVar13 = 0;
      do {
        if (pcVar17[lVar12] == '\'') {
          lVar13 = lVar13 + 1;
        }
        else if (pcVar17[lVar12] == '\0') goto code_r0x010ead24;
        lVar12 = lVar12 + 1;
      } while( true );
    }
    if (bVar2 == 4) {
      pbVar6 = (byte *)sqlite3_value_blob(pdVar16);
      piVar11 = (int *)*param_3;
      uVar3 = *(ushort *)(piVar11 + 2);
      if (((uVar3 >> 1 & 1) == 0) || (*(char *)((long)piVar11 + 10) != '\x01')) {
        if ((uVar3 >> 4 & 1) == 0) {
          if ((uVar3 & 1) == 0) {
            uVar18 = valueBytes(piVar11,1);
            uVar18 = uVar18 & 0xffffffff;
          }
          else {
            uVar18 = 0;
          }
        }
        else {
          uVar18 = (ulong)(uint)piVar11[3];
          if ((uVar3 >> 0xe & 1) != 0) {
            uVar18 = (ulong)(uint)(*piVar11 + piVar11[3]);
          }
        }
      }
      else {
        uVar18 = (ulong)(uint)piVar11[3];
      }
      puVar7 = (undefined2 *)
               contextMalloc(param_1,(-(uVar18 >> 0x1f) & 0xfffffffe00000000 | uVar18 << 1) + 4);
      if (puVar7 == (undefined2 *)0x0) {
        return;
      }
      iVar5 = (int)uVar18;
      if (0 < iVar5) {
        puVar14 = (undefined1 *)((long)puVar7 + 3);
        do {
          uVar18 = uVar18 - 1;
          puVar14[-1] = hexdigits[*pbVar6 >> 4];
          *puVar14 = hexdigits[(ulong)*pbVar6 & 0xf];
          puVar14 = puVar14 + 2;
          pbVar6 = pbVar6 + 1;
        } while (uVar18 != 0);
      }
      *(undefined2 *)((long)puVar7 + (long)(iVar5 << 1) + 2) = 0x27;
      *puVar7 = 0x2758;
      setResultStrOrError(param_1,puVar7,0xffffffff,1,0xffffffffffffffff);
      if (sqlite3Config != 0) {
        iVar5 = (*DAT_01118580)(puVar7);
        sqlite3Stat = sqlite3Stat - iVar5;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
                    /* WARNING: Could not recover jumptable at 0x010eaf14. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*DAT_01118570)(puVar7);
      return;
    }
  }
  pcVar8 = "NULL";
  iVar9 = 4;
  pcVar10 = (code *)0x0;
LAB_010eac20:
  setResultStrOrError(param_1,pcVar8,iVar9,1,pcVar10);
  return;
code_r0x010ead24:
  pcVar8 = (char *)contextMalloc(param_1,lVar13 + lVar12 + 3);
  if (pcVar8 == (char *)0x0) {
    return;
  }
  *pcVar8 = '\'';
  cVar1 = *pcVar17;
  if (cVar1 == '\0') {
    iVar5 = 1;
  }
  else {
    uVar18 = 1;
    do {
      iVar5 = (int)uVar18;
      pcVar8[iVar5] = cVar1;
      uVar18 = (long)iVar5 + 1;
      if (*pcVar17 == '\'') {
        pcVar8[uVar18] = '\'';
        uVar18 = (ulong)(iVar5 + 2);
      }
      iVar5 = (int)uVar18;
      cVar1 = pcVar17[1];
      uVar18 = uVar18 & 0xffffffff;
      pcVar17 = pcVar17 + 1;
    } while (cVar1 != '\0');
  }
  iVar9 = iVar5 + 1;
  pcVar10 = sqlite3_free;
  (pcVar8 + iVar5)[0] = '\'';
  (pcVar8 + iVar5)[1] = '\0';
  goto LAB_010eac20;
}

