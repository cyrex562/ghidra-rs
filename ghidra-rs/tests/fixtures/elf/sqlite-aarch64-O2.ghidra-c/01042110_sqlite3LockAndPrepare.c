
undefined4
sqlite3LockAndPrepare
          (long param_1,long param_2,undefined4 param_3,undefined4 param_4,undefined8 param_5,
          undefined8 *param_6,undefined8 param_7)

{
  char cVar1;
  int iVar2;
  undefined4 uVar3;
  char *pcVar4;
  ulong uVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  long lVar8;
  long lVar9;
  
  *param_6 = 0;
  if (param_1 == 0) {
    pcVar4 = "NULL";
  }
  else {
    cVar1 = *(char *)(param_1 + 0x6d);
    if (cVar1 != -0x46) {
      if (cVar1 == 'v') {
        if (param_2 == 0) goto LAB_01042254;
        uVar5 = (ulong)*(uint *)(param_1 + 0x28);
        if (0 < (int)*(uint *)(param_1 + 0x28)) {
          puVar6 = (undefined8 *)(*(long *)(param_1 + 0x20) + 8);
          do {
            puVar7 = (undefined8 *)*puVar6;
            if (puVar7 != (undefined8 *)0x0) {
              *(undefined8 *)(puVar7[1] + 8) = *puVar7;
            }
            uVar5 = uVar5 - 1;
            puVar6 = puVar6 + 4;
          } while (uVar5 != 0);
        }
        do {
          iVar2 = sqlite3Prepare(param_1,param_2,param_3,param_4,param_5,param_6,param_7);
        } while (iVar2 == 0x201);
        if (iVar2 == 0x11) {
          if ((*(int *)(param_1 + 0x48) == 0) && (iVar2 = *(int *)(param_1 + 0x28), 0 < iVar2)) {
            lVar8 = 0;
            lVar9 = 0x18;
            do {
              if ((*(ushort *)(*(long *)(*(long *)(param_1 + 0x20) + lVar9) + 0x72) >> 3 & 1) != 0)
              {
                sqlite3SchemaClear();
                iVar2 = *(int *)(param_1 + 0x28);
              }
              lVar8 = lVar8 + 1;
              lVar9 = lVar9 + 0x20;
            } while (lVar8 < iVar2);
          }
          do {
            iVar2 = sqlite3Prepare(param_1,param_2,param_3,param_4,param_5,param_6,param_7);
          } while (iVar2 == 0x201);
          if (iVar2 != 0x11) goto LAB_010422a0;
          if ((*(int *)(param_1 + 0x48) == 0) && (iVar2 = *(int *)(param_1 + 0x28), 0 < iVar2)) {
            lVar8 = 0;
            lVar9 = 0x18;
            do {
              if ((*(ushort *)(*(long *)(*(long *)(param_1 + 0x20) + lVar9) + 0x72) >> 3 & 1) != 0)
              {
                sqlite3SchemaClear();
                iVar2 = *(int *)(param_1 + 0x28);
              }
              lVar8 = lVar8 + 1;
              lVar9 = lVar9 + 0x20;
            } while (lVar8 < iVar2);
          }
          iVar2 = 0x11;
        }
        else {
LAB_010422a0:
          if ((iVar2 == 0) && (*(char *)(param_1 + 99) == '\0')) {
            uVar3 = 0;
            goto LAB_010422c0;
          }
        }
        uVar3 = apiHandleError(param_1,iVar2);
LAB_010422c0:
        *(undefined4 *)(param_1 + 0x288) = 0;
        return uVar3;
      }
      if (cVar1 != 'm') {
        pcVar4 = "invalid";
        goto LAB_01042244;
      }
    }
    pcVar4 = "unopened";
  }
LAB_01042244:
  sqlite3_log(0x15,"API call with %s database connection pointer",pcVar4);
LAB_01042254:
  sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x20786,&DAT_01004379);
  return 0x15;
}

