
void sqlite3AddGenerated(undefined8 *param_1,long param_2,undefined8 *param_3)

{
  byte *pbVar1;
  ushort uVar2;
  long lVar3;
  ushort uVar4;
  uint uVar5;
  byte *pbVar6;
  undefined8 *puVar7;
  char *pcVar8;
  
  lVar3 = param_1[0x27];
  if (lVar3 == 0) goto LAB_00437dcb;
  if (*(char *)((long)param_1 + 0x10c) == '\x01') {
    sqlite3ErrorMsg(param_1,"virtual tables cannot use computed columns");
    goto LAB_00437dcb;
  }
  puVar7 = (undefined8 *)(((long)*(short *)(lVar3 + 0x36) + -1) * 0x10 + *(long *)(lVar3 + 8));
  if (*(short *)((long)puVar7 + 0xc) == 0) {
    if (param_3 == (undefined8 *)0x0) {
LAB_00437e34:
      *(short *)(lVar3 + 0x38) = *(short *)(lVar3 + 0x38) + -1;
      uVar5 = 0x20;
      uVar4 = 0x20;
LAB_00437d6e:
      uVar2 = *(ushort *)((long)puVar7 + 0xe);
      uVar4 = uVar4 | uVar2;
      *(ushort *)((long)puVar7 + 0xe) = uVar4;
      *(uint *)(lVar3 + 0x30) = *(uint *)(lVar3 + 0x30) | uVar5;
      if ((uVar2 & 1) != 0) {
        *(ushort *)((long)puVar7 + 0xe) = uVar4 | 1;
        sqlite3ErrorMsg(param_1,"generated columns cannot be part of the PRIMARY KEY");
      }
      sqlite3ColumnSetExpr(param_1,lVar3,puVar7,param_2);
      return;
    }
    if (*(int *)(param_3 + 1) == 7) {
      pbVar6 = (byte *)*param_3;
      if (pbVar6 != (byte *)0x0) {
        pbVar1 = pbVar6 + 7;
        pcVar8 = "virtual";
        do {
          if ((*pcVar8 == 0) || (sqlite3UpperToLower[(byte)*pcVar8] != sqlite3UpperToLower[*pbVar6])
             ) {
            if (sqlite3UpperToLower[(byte)*pcVar8] != sqlite3UpperToLower[*pbVar6])
            goto LAB_00437db0;
            break;
          }
          pbVar6 = pbVar6 + 1;
          pcVar8 = pcVar8 + 1;
        } while (pbVar6 != pbVar1);
        goto LAB_00437e34;
      }
    }
    else if ((*(int *)(param_3 + 1) == 6) && (pbVar6 = (byte *)*param_3, pbVar6 != (byte *)0x0)) {
      pbVar1 = pbVar6 + 6;
      pcVar8 = "stored";
      do {
        if ((*pcVar8 == 0) || (sqlite3UpperToLower[(byte)*pcVar8] != sqlite3UpperToLower[*pbVar6]))
        {
          if (sqlite3UpperToLower[(byte)*pcVar8] != sqlite3UpperToLower[*pbVar6]) goto LAB_00437db0;
          break;
        }
        pbVar6 = pbVar6 + 1;
        pcVar8 = pcVar8 + 1;
      } while (pbVar6 != pbVar1);
      uVar5 = 0x40;
      uVar4 = 0x40;
      goto LAB_00437d6e;
    }
  }
LAB_00437db0:
  sqlite3ErrorMsg(param_1,"error in generated column \"%s\"",*puVar7);
LAB_00437dcb:
  if (param_2 == 0) {
    return;
  }
  sqlite3ExprDeleteNN(*param_1,param_2);
  return;
}

