
void sqlite3CodeVerifyNamedSchema(long *param_1,long param_2)

{
  byte bVar1;
  byte bVar2;
  long lVar3;
  uint uVar4;
  long *plVar5;
  long lVar6;
  long lVar7;
  
  lVar3 = *param_1;
  if (*(int *)(lVar3 + 0x28) < 1) {
    return;
  }
  lVar6 = 0;
  do {
    plVar5 = (long *)(lVar6 * 0x20 + *(long *)(lVar3 + 0x20));
    if (plVar5[1] != 0) {
      if (param_2 != 0) {
        lVar7 = 0;
        do {
          bVar1 = *(byte *)(param_2 + lVar7);
          bVar2 = *(byte *)(*plVar5 + lVar7);
          if (bVar1 == bVar2) {
            if (bVar1 == 0) break;
          }
          else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[bVar2]) goto LAB_004696f0;
          lVar7 = lVar7 + 1;
        } while( true );
      }
      plVar5 = (long *)param_1[0x14];
      if ((long *)param_1[0x14] == (long *)0x0) {
        plVar5 = param_1;
      }
      uVar4 = 1 << ((byte)lVar6 & 0x1f);
      if (((*(uint *)((long)plVar5 + 0x74) & uVar4) == 0) &&
         (*(uint *)((long)plVar5 + 0x74) = *(uint *)((long)plVar5 + 0x74) | uVar4, lVar6 == 1)) {
        sqlite3OpenTempDatabase();
      }
    }
LAB_004696f0:
    lVar6 = lVar6 + 1;
    if (*(int *)(lVar3 + 0x28) <= (int)lVar6) {
      return;
    }
  } while( true );
}

