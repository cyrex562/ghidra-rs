
char * sqlite3FindFunction(long param_1,byte *param_2,int param_3,uint param_4,byte param_5)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  size_t sVar4;
  long lVar5;
  char *pcVar6;
  char *pcVar7;
  byte *pbVar8;
  char *pcVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  bool bVar13;
  uint local_48;
  
  if (param_2 == (byte *)0x0) {
    local_48 = 0;
  }
  else {
    sVar4 = strlen((char *)param_2);
    local_48 = (uint)sVar4 & 0x3fffffff;
  }
  lVar5 = findElementWithHash(param_1 + 0x248,param_2,0);
  if (*(char **)(lVar5 + 0x10) != (char *)0x0) {
    pcVar9 = *(char **)(lVar5 + 0x10);
    pcVar7 = (char *)0x0;
    uVar3 = 0;
LAB_00415de7:
    do {
      pcVar6 = pcVar9;
      iVar11 = (int)*pcVar6;
      if (param_3 != iVar11) {
        if (param_3 == -2) {
          do {
            if (*(long *)(pcVar6 + 0x18) != 0) {
              uVar10 = 6;
              goto LAB_00415dd7;
            }
            pcVar6 = *(char **)(pcVar6 + 0x10);
            if (pcVar6 == (char *)0x0) goto LAB_00415e1d;
          } while (*pcVar6 != -2);
        }
        else {
          do {
            if ((char)iVar11 < '\0') {
              uVar2 = *(uint *)(pcVar6 + 4);
              uVar12 = 1;
              goto joined_r0x00415dc5;
            }
            pcVar6 = *(char **)(pcVar6 + 0x10);
            if (pcVar6 == (char *)0x0) goto LAB_00415e1d;
            iVar11 = (int)*pcVar6;
          } while (param_3 != iVar11);
        }
      }
      uVar12 = 4;
      uVar2 = *(uint *)(pcVar6 + 4);
joined_r0x00415dc5:
      if ((param_4 & 0xff) != (uVar2 & 3)) {
        uVar10 = uVar12 + 1;
        if ((uVar2 & param_4 & 0xff & 2) == 0) {
          uVar10 = uVar12;
        }
LAB_00415dd7:
        if (uVar3 < uVar10) goto LAB_00415ddb;
LAB_00415e12:
        pcVar9 = *(char **)(pcVar6 + 0x10);
        if (*(char **)(pcVar6 + 0x10) == (char *)0x0) break;
        goto LAB_00415de7;
      }
      uVar10 = uVar12 + 2;
      if (uVar10 <= uVar3) goto LAB_00415e12;
LAB_00415ddb:
      pcVar9 = *(char **)(pcVar6 + 0x10);
      pcVar7 = pcVar6;
      uVar3 = uVar10;
    } while (*(char **)(pcVar6 + 0x10) != (char *)0x0);
LAB_00415e1d:
    if (param_5 != 0) {
      bVar13 = uVar3 != 6;
      goto joined_r0x00415e30;
    }
    if (pcVar7 == (char *)0x0) goto LAB_0041612a;
    if (((*(byte *)(param_1 + 0x2c) & 2) != 0) &&
       (pcVar9 = (char *)(&sqlite3BuiltinFunctions)
                         [(int)(((byte)sqlite3UpperToLower[*param_2] + local_48) % 0x17)],
       pcVar9 != (char *)0x0)) goto LAB_00415fa0;
    goto LAB_00416085;
  }
  if (param_5 == 0) {
LAB_0041612a:
    pcVar7 = (char *)0x0;
    pcVar9 = (char *)(&sqlite3BuiltinFunctions)
                     [(int)(((byte)sqlite3UpperToLower[*param_2] + local_48) % 0x17)];
    if (pcVar9 == (char *)0x0) {
      return (char *)0x0;
    }
LAB_00415fa0:
    lVar5 = 0;
    do {
      bVar1 = *(byte *)(*(long *)(pcVar9 + 0x38) + lVar5);
      if (bVar1 == param_2[lVar5]) {
        if (bVar1 == 0) {
          uVar3 = 0;
          goto LAB_00416034;
        }
      }
      else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[param_2[lVar5]]) goto LAB_004160d0;
      lVar5 = lVar5 + 1;
    } while( true );
  }
  goto LAB_00415e3e;
LAB_004160d0:
  pcVar9 = *(char **)(pcVar9 + 0x40);
  if (pcVar9 == (char *)0x0) goto code_r0x004160dd;
  goto LAB_00415fa0;
code_r0x004160dd:
  bVar13 = true;
  goto joined_r0x00415e30;
LAB_00416034:
  do {
    iVar11 = (int)*pcVar9;
    if (param_3 != iVar11) {
      if (param_3 == -2) {
        do {
          if (*(long *)(pcVar9 + 0x18) != 0) {
            uVar2 = 6;
            goto LAB_00416024;
          }
          pcVar9 = *(char **)(pcVar9 + 0x10);
          if (pcVar9 == (char *)0x0) goto LAB_00416067;
        } while (*pcVar9 != -2);
      }
      else {
        do {
          if ((char)iVar11 < '\0') {
            uVar12 = *(uint *)(pcVar9 + 4);
            uVar10 = 1;
            goto joined_r0x00416014;
          }
          pcVar9 = *(char **)(pcVar9 + 0x10);
          if (pcVar9 == (char *)0x0) goto LAB_00416067;
          iVar11 = (int)*pcVar9;
        } while (param_3 != iVar11);
      }
    }
    uVar10 = 4;
    uVar12 = *(uint *)(pcVar9 + 4);
joined_r0x00416014:
    if ((param_4 & 0xff) != (uVar12 & 3)) {
      uVar2 = uVar10 + 1;
      if ((uVar12 & param_4 & 0xff & 2) == 0) {
        uVar2 = uVar10;
      }
LAB_00416024:
      if (uVar2 <= uVar3) goto LAB_0041605c;
LAB_00416028:
      uVar3 = uVar2;
      pcVar7 = pcVar9;
      pcVar9 = *(char **)(pcVar7 + 0x10);
      if (pcVar9 == (char *)0x0) break;
      goto LAB_00416034;
    }
    uVar2 = uVar10 + 2;
    if (uVar3 < uVar10 + 2) goto LAB_00416028;
LAB_0041605c:
    pcVar9 = *(char **)(pcVar9 + 0x10);
  } while (pcVar9 != (char *)0x0);
LAB_00416067:
  bVar13 = uVar3 != 6;
joined_r0x00415e30:
  if (((param_5 & 1) == 0) || (!bVar13)) {
    if (pcVar7 != (char *)0x0) {
LAB_00416085:
      if (*(long *)(pcVar7 + 0x18) != 0) {
        return pcVar7;
      }
      if ((param_5 & 1) != 0) {
        return pcVar7;
      }
    }
  }
  else {
LAB_00415e3e:
    pcVar7 = (char *)sqlite3DbMallocZero(param_1,local_48 + 0x49);
    if (pcVar7 != (char *)0x0) {
      *pcVar7 = (char)param_3;
      *(char **)(pcVar7 + 0x38) = pcVar7 + 0x48;
      *(uint *)(pcVar7 + 4) = param_4 & 0xff;
      pbVar8 = memcpy(pcVar7 + 0x48,param_2,(long)(int)(local_48 + 1));
      bVar1 = pcVar7[0x48];
      if (bVar1 != 0) {
        do {
          *pbVar8 = sqlite3UpperToLower[bVar1];
          bVar1 = pbVar8[1];
          pbVar8 = pbVar8 + 1;
        } while (bVar1 != 0);
        pbVar8 = *(byte **)(pcVar7 + 0x38);
      }
      pcVar9 = (char *)sqlite3HashInsert(param_1 + 0x248,pbVar8,pcVar7);
      if (pcVar7 == pcVar9) {
        sqlite3DbFreeNN(param_1,pcVar7);
        pcVar7 = (char *)0x0;
        sqlite3OomFault(param_1);
        return pcVar7;
      }
      *(char **)(pcVar7 + 0x10) = pcVar9;
      return pcVar7;
    }
  }
  return (char *)0x0;
}

