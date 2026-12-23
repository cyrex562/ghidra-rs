
int * sqlite3SrcListAppendFromTerm
                (long *param_1,long param_2,long *param_3,long *param_4,undefined8 *param_5,
                long param_6,long param_7,long param_8)

{
  byte bVar1;
  char *pcVar2;
  int iVar3;
  int *piVar4;
  long *plVar5;
  ____u8 dest;
  ulong uVar6;
  byte bVar7;
  long lVar8;
  ulong uVar9;
  ____const_u8 src;
  long lVar10;
  
  lVar8 = *param_1;
  if ((param_2 == 0) && (param_7 != 0 || param_8 != 0)) {
    pcVar2 = "ON";
    if (param_7 == 0) {
      pcVar2 = "USING";
    }
    sqlite3ErrorMsg(param_1,"a JOIN clause is required before %s",pcVar2);
  }
  else {
    piVar4 = (int *)sqlite3SrcListAppend(param_1,param_2,param_3,param_4);
    if (piVar4 != (int *)0x0) {
      iVar3 = *piVar4;
      if ((1 < *(byte *)((long)param_1 + 0x10c)) &&
         (lVar10 = *(long *)(piVar4 + (long)iVar3 * 0x1c + -0x16), lVar10 != 0)) {
        if ((param_4 == (long *)0x0) || (*param_4 == 0)) {
          param_4 = param_3;
        }
        if (*(byte *)((long)param_1 + 0x10c) != 3) {
          if (*param_1 == 0) {
            plVar5 = (long *)sqlite3Malloc(0x20);
          }
          else {
            plVar5 = (long *)sqlite3DbMallocRawNN(*param_1,0x20);
          }
          if (plVar5 != (long *)0x0) {
            plVar5[2] = 0;
            plVar5[3] = 0;
            *plVar5 = lVar10;
            plVar5[1] = 0;
            lVar10 = *param_4;
            plVar5[2] = param_4[1];
            plVar5[1] = lVar10;
            lVar10 = param_1[0x31];
            param_1[0x31] = (long)plVar5;
            plVar5[3] = lVar10;
          }
        }
      }
      uVar9 = (ulong)*(uint *)(param_5 + 1);
      if (*(uint *)(param_5 + 1) != 0) {
        src = (____const_u8)*param_5;
        if (src == (____const_u8)0x0) {
          dest = (____u8)0x0;
        }
        else {
          dest = (____u8)sqlite3DbMallocRawNN(lVar8,uVar9 + 1);
          if (dest != (____u8)0x0) {
            memcpyFast(dest,src,uVar9);
            bVar7 = *dest;
            dest[uVar9] = 0;
            if ((char)sqlite3CtypeMap[bVar7] < '\0') {
              uVar9 = 0;
              bVar1 = 0x5d;
              if (bVar7 != 0x5b) {
                bVar1 = bVar7;
              }
              uVar6 = 1;
              while( true ) {
                bVar7 = dest[(int)uVar6];
                if ((dest[(int)uVar6] == bVar1) &&
                   (uVar6 = (long)(int)uVar6 + 1, bVar7 = bVar1, dest[uVar6] != bVar1)) break;
                dest[uVar9] = bVar7;
                uVar9 = uVar9 + 1;
                uVar6 = (ulong)((int)uVar6 + 1);
              }
              dest[uVar9 & 0xffffffff] = 0;
            }
          }
        }
        *(____u8 *)(piVar4 + (long)iVar3 * 0x1c + -0x14) = dest;
      }
      *(long *)(piVar4 + (long)iVar3 * 0x1c + -0x10) = param_6;
      *(long *)(piVar4 + (long)iVar3 * 0x1c + -8) = param_7;
      *(long *)(piVar4 + (long)iVar3 * 0x1c + -6) = param_8;
      return piVar4;
    }
  }
  if (param_7 != 0) {
    sqlite3ExprDeleteNN(lVar8,param_7);
  }
  sqlite3IdListDelete(lVar8,param_8);
  if (param_6 != 0) {
    clearSelect(lVar8,param_6,1);
  }
  return (int *)0x0;
}

