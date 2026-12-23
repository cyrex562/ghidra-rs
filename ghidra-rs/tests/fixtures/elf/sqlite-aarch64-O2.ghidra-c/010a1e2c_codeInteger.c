
void codeInteger(long param_1,long param_2,int param_3,ulong param_4)

{
  char *pcVar1;
  double dVar2;
  int iVar3;
  byte bVar4;
  int iVar5;
  usize uVar6;
  double *pdVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  char cVar10;
  undefined4 *puVar11;
  byte *pbVar12;
  undefined8 *puVar13;
  c_char *s;
  double local_50;
  double local_48;
  
  puVar13 = *(undefined8 **)(param_1 + 0x10);
  if ((*(byte *)(param_2 + 5) >> 2 & 1) != 0) {
    iVar3 = *(int *)(puVar13 + 0x13);
    iVar5 = -*(int *)(param_2 + 8);
    if (param_3 == 0) {
      iVar5 = *(int *)(param_2 + 8);
    }
    if (iVar3 < *(int *)((long)puVar13 + 0x9c)) {
      puVar11 = (undefined4 *)(puVar13[0x12] + (long)iVar3 * 0x18);
      *(int *)(puVar13 + 0x13) = iVar3 + 1;
      *puVar11 = 0x46;
      puVar11[1] = iVar5;
      puVar11[2] = (int)param_4;
      puVar11[3] = 0;
      *(undefined8 *)(puVar11 + 4) = 0;
      return;
    }
    growOp3(puVar13,0x46,iVar5,param_4,0);
    return;
  }
  s = *(c_char **)(param_2 + 8);
  iVar5 = sqlite3DecOrHexToI64(s,&local_50);
  if (((iVar5 == 2) || (param_3 == 0 && iVar5 == 3)) || ((param_3 != 0 && (local_50 == -0.0)))) {
    if (s == (c_char *)0x0) {
      return;
    }
    bVar4 = *s;
    pbVar12 = &DAT_010010c5;
    if (bVar4 == 0) {
      cVar10 = '\0';
LAB_010a1fa8:
      if (cVar10 != sqlite3UpperToLower[*pbVar12]) {
        uVar6 = strlen(s);
        sqlite3AtoF(s,&local_48,(uint)uVar6 & 0x3fffffff,1);
        if (param_3 != 0) {
          local_48 = -local_48;
        }
        pdVar7 = (double *)sqlite3DbMallocRawNN(*puVar13,8);
        if (pdVar7 != (double *)0x0) {
          *pdVar7 = local_48;
        }
        uVar8 = 0x98;
        uVar9 = 0xfffffff3;
        goto LAB_010a2044;
      }
    }
    else {
      if (bVar4 != 0x30) {
LAB_010a1edc:
        cVar10 = sqlite3UpperToLower[bVar4];
        goto LAB_010a1fa8;
      }
      bVar4 = s[1];
      if (bVar4 == 0) {
        pbVar12 = &DAT_010010c6;
        cVar10 = '\0';
        goto LAB_010a1fa8;
      }
      if ((bVar4 & 0xdf) != 0x58) {
        pbVar12 = &DAT_010010c6;
        goto LAB_010a1edc;
      }
    }
    pcVar1 = "-";
    if (param_3 == 0) {
      pcVar1 = "";
    }
    sqlite3ErrorMsg(param_1,"hex literal too big: %s%s",pcVar1,s);
  }
  else {
    pdVar7 = (double *)sqlite3DbMallocRawNN(*puVar13,8);
    if (pdVar7 != (double *)0x0) {
      dVar2 = -0.0;
      if (iVar5 != 3) {
        dVar2 = (double)-(long)local_50;
      }
      if (param_3 == 0) {
        dVar2 = local_50;
      }
      *pdVar7 = dVar2;
    }
    uVar8 = 0x47;
    uVar9 = 0xfffffff2;
LAB_010a2044:
    sqlite3VdbeAddOp4(puVar13,uVar8,0,param_4 & 0xffffffff,0,pdVar7,uVar9);
  }
  return;
}

