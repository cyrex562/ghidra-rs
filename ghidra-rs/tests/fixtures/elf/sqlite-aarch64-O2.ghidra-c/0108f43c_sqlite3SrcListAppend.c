
int * sqlite3SrcListAppend
                (undefined8 *param_1,undefined4 *param_2,undefined8 *param_3,undefined8 *param_4)

{
  byte bVar1;
  int *piVar2;
  ____u8 puVar3;
  int iVar4;
  ulong uVar5;
  byte bVar6;
  undefined8 uVar7;
  ulong uVar8;
  ____const_u8 puVar9;
  
  uVar7 = *param_1;
  if (param_2 == (undefined4 *)0x0) {
    piVar2 = (int *)sqlite3DbMallocRawNN(uVar7,0x78);
    if (piVar2 == (int *)0x0) {
      return (int *)0x0;
    }
    iVar4 = 1;
    piVar2[0] = 1;
    piVar2[1] = 1;
    piVar2[0x14] = 0;
    piVar2[0x15] = 0;
    piVar2[0x12] = 0;
    piVar2[0x13] = 0;
    piVar2[4] = 0;
    piVar2[5] = 0;
    piVar2[2] = 0;
    piVar2[3] = 0;
    piVar2[8] = 0;
    piVar2[9] = 0;
    piVar2[6] = 0;
    piVar2[7] = 0;
    piVar2[0xc] = 0;
    piVar2[0xd] = 0;
    piVar2[10] = 0;
    piVar2[0xb] = 0;
    piVar2[0x10] = 0;
    piVar2[0x11] = 0;
    piVar2[0xe] = 0;
    piVar2[0xf] = 0;
    piVar2[0x18] = 0;
    piVar2[0x19] = 0;
    piVar2[0x16] = 0;
    piVar2[0x17] = 0;
    piVar2[0x1c] = 0;
    piVar2[0x1d] = 0;
    piVar2[0x1a] = 0;
    piVar2[0x1b] = 0;
    piVar2[0x12] = -1;
  }
  else {
    piVar2 = (int *)sqlite3SrcListEnlarge(param_1,param_2,1,*param_2);
    if (piVar2 == (int *)0x0) {
      sqlite3SrcListDelete(uVar7,param_2);
      return (int *)0x0;
    }
    iVar4 = *piVar2;
  }
  if ((param_4 == (undefined8 *)0x0) ||
     (puVar9 = (____const_u8)*param_4, puVar9 == (____const_u8)0x0)) {
    if ((param_3 == (undefined8 *)0x0) ||
       (puVar9 = (____const_u8)*param_3, puVar9 == (____const_u8)0x0)) {
      puVar3 = (____u8)0x0;
    }
    else {
      uVar8 = (ulong)*(uint *)(param_3 + 1);
      puVar3 = (____u8)sqlite3DbMallocRawNN(uVar7,uVar8 + 1);
      if (puVar3 != (____u8)0x0) {
        memcpyFast(puVar3,puVar9,uVar8);
        puVar3[uVar8] = 0;
        bVar6 = *puVar3;
        if ((char)sqlite3CtypeMap[bVar6] < '\0') {
          uVar8 = 0;
          bVar1 = 0x5d;
          if (bVar6 != 0x5b) {
            bVar1 = bVar6;
          }
          uVar5 = 1;
          while( true ) {
            bVar6 = puVar3[(int)uVar5];
            if ((puVar3[(int)uVar5] == bVar1) &&
               (uVar5 = (long)(int)uVar5 + 1, bVar6 = bVar1, puVar3[uVar5] != bVar1)) break;
            puVar3[uVar8] = bVar6;
            uVar8 = uVar8 + 1;
            uVar5 = (ulong)((int)uVar5 + 1);
          }
          puVar3[uVar8 & 0xffffffff] = 0;
        }
      }
    }
    (piVar2 + (long)iVar4 * 0x1c + -0x18)[0] = 0;
    (piVar2 + (long)iVar4 * 0x1c + -0x18)[1] = 0;
    *(____u8 *)(piVar2 + (long)iVar4 * 0x1c + -0x16) = puVar3;
  }
  else {
    uVar8 = (ulong)*(uint *)(param_4 + 1);
    puVar3 = (____u8)sqlite3DbMallocRawNN(uVar7,uVar8 + 1);
    if (puVar3 != (____u8)0x0) {
      memcpyFast(puVar3,puVar9,uVar8);
      puVar3[uVar8] = 0;
      bVar6 = *puVar3;
      if ((char)sqlite3CtypeMap[bVar6] < '\0') {
        uVar8 = 0;
        bVar1 = 0x5d;
        if (bVar6 != 0x5b) {
          bVar1 = bVar6;
        }
        uVar5 = 1;
        while( true ) {
          bVar6 = puVar3[(int)uVar5];
          if ((puVar3[(int)uVar5] == bVar1) &&
             (uVar5 = (long)(int)uVar5 + 1, bVar6 = bVar1, puVar3[uVar5] != bVar1)) break;
          puVar3[uVar8] = bVar6;
          uVar8 = uVar8 + 1;
          uVar5 = (ulong)((int)uVar5 + 1);
        }
        puVar3[uVar8 & 0xffffffff] = 0;
      }
    }
    *(____u8 *)(piVar2 + (long)iVar4 * 0x1c + -0x16) = puVar3;
    if ((param_3 == (undefined8 *)0x0) ||
       (puVar9 = (____const_u8)*param_3, puVar9 == (____const_u8)0x0)) {
      (piVar2 + (long)iVar4 * 0x1c + -0x18)[0] = 0;
      (piVar2 + (long)iVar4 * 0x1c + -0x18)[1] = 0;
    }
    else {
      uVar8 = (ulong)*(uint *)(param_3 + 1);
      puVar3 = (____u8)sqlite3DbMallocRawNN(uVar7,uVar8 + 1);
      if (puVar3 != (____u8)0x0) {
        memcpyFast(puVar3,puVar9,uVar8);
        puVar3[uVar8] = 0;
        bVar6 = *puVar3;
        if ((char)sqlite3CtypeMap[bVar6] < '\0') {
          uVar8 = 0;
          bVar1 = 0x5d;
          if (bVar6 != 0x5b) {
            bVar1 = bVar6;
          }
          uVar5 = 1;
          while( true ) {
            bVar6 = puVar3[(int)uVar5];
            if ((puVar3[(int)uVar5] == bVar1) &&
               (uVar5 = (long)(int)uVar5 + 1, bVar6 = bVar1, puVar3[uVar5] != bVar1)) break;
            puVar3[uVar8] = bVar6;
            uVar8 = uVar8 + 1;
            uVar5 = (ulong)((int)uVar5 + 1);
          }
          puVar3[uVar8 & 0xffffffff] = 0;
          *(____u8 *)(piVar2 + (long)iVar4 * 0x1c + -0x18) = puVar3;
          return piVar2;
        }
      }
      *(____u8 *)(piVar2 + (long)iVar4 * 0x1c + -0x18) = puVar3;
    }
  }
  return piVar2;
}

