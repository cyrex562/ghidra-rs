
void sqlite3AddGenerated(undefined8 *param_1,long param_2,undefined8 *param_3)

{
  long lVar1;
  uint uVar2;
  ushort uVar3;
  uint uVar4;
  byte *pbVar5;
  char cVar6;
  long lVar7;
  
  lVar7 = param_1[0x27];
  if (lVar7 == 0) goto joined_r0x0108be00;
  if (*(char *)((long)param_1 + 0x10c) == '\x01') {
    sqlite3ErrorMsg(param_1,"virtual tables cannot use computed columns");
    goto joined_r0x0108be00;
  }
  lVar1 = *(long *)(lVar7 + 8) + (long)*(short *)(lVar7 + 0x36) * 0x10;
  if (*(short *)(lVar1 + -4) != 0) goto LAB_0108bdec;
  if (param_3 == (undefined8 *)0x0) {
LAB_0108bfd0:
    *(short *)(lVar7 + 0x38) = *(short *)(lVar7 + 0x38) + -1;
    uVar4 = 0x20;
    goto LAB_0108bfe0;
  }
  if (*(int *)(param_3 + 1) == 6) {
    pbVar5 = (byte *)*param_3;
    if (pbVar5 != (byte *)0x0) {
      if ((*pbVar5 & 0xdf) == 0x53) {
        if ((pbVar5[1] & 0xdf) != 0x54) {
          cVar6 = 't';
          pbVar5 = pbVar5 + 1;
          goto LAB_0108bf90;
        }
        if ((pbVar5[2] & 0xdf) != 0x4f) {
          cVar6 = 'o';
          pbVar5 = pbVar5 + 2;
          goto LAB_0108bf90;
        }
        if ((pbVar5[3] & 0xdf) != 0x52) {
          cVar6 = 'r';
          pbVar5 = pbVar5 + 3;
          goto LAB_0108bf90;
        }
        if ((pbVar5[4] & 0xdf) != 0x45) {
          cVar6 = 'e';
          pbVar5 = pbVar5 + 4;
          goto LAB_0108bf90;
        }
        pbVar5 = pbVar5 + 5;
        if ((*pbVar5 & 0xdf) != 0x44) {
          cVar6 = 'd';
          goto LAB_0108bf90;
        }
      }
      else {
        cVar6 = 's';
LAB_0108bf90:
        if (cVar6 != sqlite3UpperToLower[*pbVar5]) goto LAB_0108bdec;
      }
      uVar4 = 0x40;
LAB_0108bfe0:
      uVar3 = *(ushort *)(lVar1 + -2);
      uVar2 = *(uint *)(lVar7 + 0x30);
      *(ushort *)(lVar1 + -2) = uVar3 | (ushort)uVar4;
      *(uint *)(lVar7 + 0x30) = uVar2 | uVar4;
      if (((uVar3 & 1) != 0) && ((uVar3 & 0x60) != 0 || uVar4 != 0)) {
        sqlite3ErrorMsg(param_1,"generated columns cannot be part of the PRIMARY KEY");
      }
      sqlite3ColumnSetExpr(param_1,lVar7,(undefined8 *)(lVar1 + -0x10),param_2);
      return;
    }
  }
  else if ((*(int *)(param_3 + 1) == 7) && (pbVar5 = (byte *)*param_3, pbVar5 != (byte *)0x0)) {
    if ((*pbVar5 & 0xdf) == 0x56) {
      if ((pbVar5[1] & 0xdf) == 0x49) {
        if ((pbVar5[2] & 0xdf) == 0x52) {
          if ((pbVar5[3] & 0xdf) == 0x54) {
            if ((pbVar5[4] & 0xdf) == 0x55) {
              if ((pbVar5[5] & 0xdf) == 0x41) {
                pbVar5 = pbVar5 + 6;
                if ((*pbVar5 & 0xdf) == 0x4c) goto LAB_0108bfd0;
                cVar6 = 'l';
              }
              else {
                cVar6 = 'a';
                pbVar5 = pbVar5 + 5;
              }
            }
            else {
              cVar6 = 'u';
              pbVar5 = pbVar5 + 4;
            }
          }
          else {
            cVar6 = 't';
            pbVar5 = pbVar5 + 3;
          }
        }
        else {
          cVar6 = 'r';
          pbVar5 = pbVar5 + 2;
        }
      }
      else {
        cVar6 = 'i';
        pbVar5 = pbVar5 + 1;
      }
    }
    else {
      cVar6 = 'v';
    }
    if (cVar6 == sqlite3UpperToLower[*pbVar5]) goto LAB_0108bfd0;
  }
LAB_0108bdec:
  sqlite3ErrorMsg(param_1,"error in generated column \"%s\"",*(undefined8 *)(lVar1 + -0x10));
joined_r0x0108be00:
  if (param_2 == 0) {
    return;
  }
  sqlite3ExprDeleteNN(*param_1,param_2);
  return;
}

