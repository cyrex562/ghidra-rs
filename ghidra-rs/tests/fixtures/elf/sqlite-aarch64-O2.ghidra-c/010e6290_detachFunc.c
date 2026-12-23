
void detachFunc(long *param_1,undefined8 param_2,long *param_3)

{
  undefined8 *puVar1;
  byte *pbVar2;
  byte bVar3;
  byte *pbVar4;
  long lVar5;
  char *pcVar6;
  long lVar7;
  long *plVar8;
  long lVar9;
  ulong uVar10;
  long lVar11;
  byte *pbVar12;
  undefined1 auVar13 [16];
  undefined1 auStack_b0 [128];
  
  lVar7 = *param_3;
  if (lVar7 == 0) {
LAB_010e62e8:
    pbVar4 = (byte *)0x0;
  }
  else if ((((*(ushort *)(lVar7 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar7 + 10) == '\x01'))
  {
    pbVar4 = *(byte **)(lVar7 + 0x10);
  }
  else {
    if ((*(ushort *)(lVar7 + 8) & 1) != 0) goto LAB_010e62e8;
    auVar13 = valueToText(lVar7,1);
    param_2 = auVar13._8_8_;
    pbVar4 = auVar13._0_8_;
  }
  lVar7 = *(long *)(*param_1 + 0x28);
  pbVar2 = (byte *)0x100607c;
  if (pbVar4 != (byte *)0x0) {
    pbVar2 = pbVar4;
  }
  if (0 < (int)*(uint *)(lVar7 + 0x28)) {
    uVar10 = 0;
    pcVar6 = "cannot detach database %s";
LAB_010e634c:
    puVar1 = (undefined8 *)(*(long *)(lVar7 + 0x20) + uVar10 * 0x20);
    lVar5 = puVar1[1];
    if (lVar5 != 0) {
      pbVar4 = (byte *)*puVar1;
      pbVar12 = pbVar2;
      do {
        bVar3 = *pbVar4;
        if (bVar3 == *pbVar12) {
          if (bVar3 == 0) {
            if (uVar10 < 2) {
              pcVar6 = "cannot detach database %s";
            }
            else {
              if ((*(char *)(lVar5 + 0x10) == '\0') && (*(int *)(lVar5 + 0x18) == 0)) {
                plVar8 = *(long **)(*(long *)(*(long *)(lVar7 + 0x20) + 0x38) + 0x40);
                if (plVar8 != (long *)0x0) {
                  lVar9 = puVar1[3];
                  do {
                    lVar11 = plVar8[2];
                    if (*(long *)(lVar11 + 0x30) == lVar9) {
                      *(undefined8 *)(lVar11 + 0x30) = *(undefined8 *)(lVar11 + 0x28);
                    }
                    plVar8 = (long *)*plVar8;
                  } while (plVar8 != (long *)0x0);
                }
                sqlite3BtreeClose(lVar5,param_2,"cannot detach database %s");
                puVar1[1] = 0;
                puVar1[3] = 0;
                sqlite3CollapseDatabaseArray(lVar7);
                return;
              }
              pcVar6 = "database %s is locked";
            }
            goto LAB_010e6408;
          }
        }
        else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar12]) goto LAB_010e633c;
        pbVar4 = pbVar4 + 1;
        pbVar12 = pbVar12 + 1;
      } while( true );
    }
    goto LAB_010e6340;
  }
  pcVar6 = "no such database: %s";
LAB_010e6408:
  sqlite3_snprintf(0x80,auStack_b0,pcVar6);
  *(undefined4 *)((long)param_1 + 0x24) = 1;
  sqlite3VdbeMemSetStr(*param_1,auStack_b0,0xffffffffffffffff,1,0xffffffffffffffff);
  return;
LAB_010e633c:
  if (uVar10 == 0) {
    pbVar4 = &DAT_01002ed9;
    pbVar12 = pbVar2;
    do {
      bVar3 = *pbVar4;
      if (bVar3 == *pbVar12) {
        if (bVar3 == 0) goto LAB_010e6408;
      }
      else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar12]) break;
      pbVar4 = pbVar4 + 1;
      pbVar12 = pbVar12 + 1;
    } while( true );
  }
LAB_010e6340:
  uVar10 = uVar10 + 1;
  if (uVar10 == *(uint *)(lVar7 + 0x28)) goto LAB_010e64a4;
  goto LAB_010e634c;
LAB_010e64a4:
  pcVar6 = "no such database: %s";
  goto LAB_010e6408;
}

