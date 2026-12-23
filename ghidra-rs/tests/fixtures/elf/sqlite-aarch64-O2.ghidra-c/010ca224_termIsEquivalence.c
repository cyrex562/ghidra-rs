
bool termIsEquivalence(long *param_1,char *param_2)

{
  undefined8 uVar1;
  byte bVar2;
  byte bVar3;
  bool bVar4;
  long lVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  byte *pbVar8;
  byte *pbVar9;
  
  if ((*(char *)(*param_1 + 0x5c) < '\0') ||
     (((*param_2 != '5' && (*param_2 != '-')) || ((param_2[4] & 1U) != 0)))) {
    bVar4 = false;
  }
  else {
    bVar2 = sqlite3ExprAffinity(*(undefined8 *)(param_2 + 0x10));
    bVar3 = sqlite3ExprAffinity(*(undefined8 *)(param_2 + 0x18));
    if ((bVar2 == bVar3) || ((bVar4 = false, 0x42 < bVar2 && (0x42 < bVar3)))) {
      lVar5 = sqlite3ExprCompareCollSeq(param_1,param_2);
      if ((lVar5 != 0) && (*(code **)(lVar5 + 0x18) != binCollFunc)) {
        uVar1 = *(undefined8 *)(param_2 + 0x18);
        puVar6 = (undefined8 *)sqlite3ExprCollSeq(param_1,*(undefined8 *)(param_2 + 0x10));
        if (puVar6 == (undefined8 *)0x0) {
          puVar6 = *(undefined8 **)(*param_1 + 0x10);
        }
        puVar7 = (undefined8 *)sqlite3ExprCollSeq(param_1,uVar1);
        if (puVar7 == (undefined8 *)0x0) {
          puVar7 = *(undefined8 **)(*param_1 + 0x10);
        }
        pbVar8 = (byte *)*puVar6;
        pbVar9 = (byte *)*puVar7;
        do {
          bVar2 = *pbVar8;
          bVar3 = *pbVar9;
          if (bVar2 == bVar3) {
            if (bVar2 == 0) goto LAB_010ca35c;
          }
          else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[bVar3]) {
LAB_010ca35c:
            return bVar2 == bVar3;
          }
          pbVar8 = pbVar8 + 1;
          pbVar9 = pbVar9 + 1;
        } while( true );
      }
      bVar4 = true;
    }
  }
  return bVar4;
}

