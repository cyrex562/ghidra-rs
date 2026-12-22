
undefined8 fkParentIsModified(long param_1,long param_2,long param_3,int param_4)

{
  long lVar1;
  byte bVar2;
  byte bVar3;
  short sVar4;
  long *plVar5;
  long lVar6;
  long lVar7;
  
  if (*(int *)(param_2 + 0x28) < 1) {
    return 0;
  }
  lVar1 = param_2 + (long)*(int *)(param_2 + 0x28) * 0x10;
  sVar4 = *(short *)(param_1 + 0x36);
  if (sVar4 < 1) {
    do {
      if (lVar1 == param_2 + 0x10) {
        return 0;
      }
      param_2 = param_2 + 0x20;
    } while (param_2 != lVar1);
  }
  else {
    do {
      lVar7 = 0;
LAB_0040fad0:
      do {
        if (*(int *)(param_3 + lVar7 * 4) < 0) {
          if ((int)*(short *)(param_1 + 0x34) == (int)lVar7) {
            if (param_4 != 0) goto LAB_0040fad8;
            lVar7 = lVar7 + 1;
            if ((int)sVar4 <= (int)lVar7) break;
            goto LAB_0040fad0;
          }
        }
        else {
LAB_0040fad8:
          plVar5 = (long *)(lVar7 * 0x10 + *(long *)(param_1 + 8));
          if (*(long *)(param_2 + 0x48) != 0) {
            lVar6 = 0;
            do {
              bVar2 = *(byte *)(*plVar5 + lVar6);
              bVar3 = *(byte *)(*(long *)(param_2 + 0x48) + lVar6);
              if (bVar2 == bVar3) {
                if (bVar2 == 0) {
                  return 1;
                }
              }
              else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[bVar3]) goto LAB_0040fb36;
              lVar6 = lVar6 + 1;
            } while( true );
          }
          if ((*(byte *)((long)plVar5 + 0xe) & 1) != 0) {
            return 1;
          }
        }
LAB_0040fb36:
        lVar7 = lVar7 + 1;
      } while ((int)lVar7 < (int)sVar4);
      param_2 = param_2 + 0x10;
    } while (param_2 != lVar1);
  }
  return 0;
}

