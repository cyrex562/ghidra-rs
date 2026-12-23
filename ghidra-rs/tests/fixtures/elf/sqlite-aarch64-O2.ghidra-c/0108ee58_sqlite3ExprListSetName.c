
void sqlite3ExprListSetName(long *param_1,int *param_2,undefined8 *param_3,int param_4)

{
  byte bVar1;
  int iVar2;
  byte *dest;
  undefined8 *puVar3;
  long lVar4;
  ulong uVar5;
  byte bVar6;
  undefined8 uVar7;
  ulong uVar8;
  ____const_u8 src;
  
  if (param_2 != (int *)0x0) {
    iVar2 = *param_2;
    src = (____const_u8)*param_3;
    if (src == (____const_u8)0x0) {
      dest = (byte *)0x0;
      (param_2 + (long)iVar2 * 6 + -2)[0] = 0;
      (param_2 + (long)iVar2 * 6 + -2)[1] = 0;
    }
    else {
      uVar8 = (ulong)*(uint *)(param_3 + 1);
      dest = (byte *)sqlite3DbMallocRawNN(*param_1,uVar8 + 1);
      if (dest != (____u8)0x0) {
        memcpyFast(dest,src,uVar8);
        dest[uVar8] = 0;
      }
      *(byte **)(param_2 + (long)iVar2 * 6 + -2) = dest;
    }
    if (param_4 != 0) {
      if ((dest != (byte *)0x0) && (bVar6 = *dest, (char)sqlite3CtypeMap[bVar6] < '\0')) {
        uVar8 = 0;
        bVar1 = 0x5d;
        if (bVar6 != 0x5b) {
          bVar1 = bVar6;
        }
        uVar5 = 1;
        while( true ) {
          bVar6 = dest[(int)uVar5];
          if ((dest[(int)uVar5] == bVar1) &&
             (uVar5 = (long)(int)uVar5 + 1, bVar6 = bVar1, dest[uVar5] != bVar1)) break;
          dest[uVar8] = bVar6;
          uVar8 = uVar8 + 1;
          uVar5 = (ulong)((int)uVar5 + 1);
        }
        dest[uVar8 & 0xffffffff] = 0;
      }
      if ((1 < *(byte *)((long)param_1 + 0x10c)) && (*(byte *)((long)param_1 + 0x10c) != 3)) {
        uVar7 = *(undefined8 *)(param_2 + (long)iVar2 * 6 + -2);
        if (*param_1 == 0) {
          puVar3 = (undefined8 *)sqlite3Malloc(0x20);
        }
        else {
          puVar3 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x20);
        }
        if (puVar3 != (undefined8 *)0x0) {
          puVar3[2] = 0;
          puVar3[3] = 0;
          *puVar3 = uVar7;
          puVar3[1] = 0;
          uVar7 = *param_3;
          puVar3[2] = param_3[1];
          puVar3[1] = uVar7;
          lVar4 = param_1[0x31];
          param_1[0x31] = (long)puVar3;
          puVar3[3] = lVar4;
        }
      }
    }
  }
  return;
}

