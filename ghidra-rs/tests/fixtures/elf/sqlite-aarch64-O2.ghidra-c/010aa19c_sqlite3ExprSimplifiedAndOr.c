
byte * sqlite3ExprSimplifiedAndOr(byte *param_1)

{
  byte bVar1;
  byte *pbVar2;
  byte *pbVar3;
  
  bVar1 = *param_1;
  if (bVar1 - 0x2b < 2) {
    pbVar2 = (byte *)sqlite3ExprSimplifiedAndOr(*(undefined8 *)(param_1 + 0x18));
    pbVar3 = (byte *)sqlite3ExprSimplifiedAndOr(*(undefined8 *)(param_1 + 0x10));
    if (((*(uint *)(pbVar3 + 4) & 0x10000001) == 0x10000000) ||
       ((*(uint *)(pbVar2 + 4) & 0x20000001) == 0x20000000)) {
      param_1 = pbVar2;
      if (bVar1 != 0x2c) {
        param_1 = pbVar3;
      }
    }
    else if ((((*(uint *)(pbVar3 + 4) & 0x20000001) == 0x20000000) ||
             ((*(uint *)(pbVar2 + 4) & 0x10000001) == 0x10000000)) &&
            (param_1 = pbVar3, bVar1 != 0x2c)) {
      param_1 = pbVar2;
    }
  }
  return param_1;
}

