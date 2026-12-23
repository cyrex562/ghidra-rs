
____u8 sqlite3WithDup(long param_1,int *param_2)

{
  undefined8 *puVar1;
  ____u8 puVar2;
  int iVar3;
  ____u8 dest;
  undefined8 uVar4;
  usize uVar5;
  ____u8 dest_00;
  undefined8 uVar6;
  long lVar7;
  c_char *s;
  long lVar8;
  
  if (param_2 == (int *)0x0) {
    dest = (____u8)0x0;
  }
  else {
    lVar7 = (long)*param_2 * 0x30;
    if (param_1 == 0) {
      dest = (____u8)sqlite3Malloc(lVar7 + 0x10);
    }
    else {
      dest = (____u8)sqlite3DbMallocRawNN(param_1,lVar7 + 0x10);
    }
    if (dest != (____u8)0x0) {
      fastMemset(dest,0,lVar7 + 0x10);
      iVar3 = *param_2;
      *(int *)dest = iVar3;
      if (0 < iVar3) {
        lVar7 = 0;
        lVar8 = 0x10;
        do {
          puVar1 = (undefined8 *)((long)param_2 + lVar8);
          uVar4 = sqlite3SelectDup(param_1,puVar1[2],0);
          puVar2 = dest + lVar8;
          uVar6 = puVar1[1];
          *(undefined8 *)(puVar2 + 0x10) = uVar4;
          uVar4 = sqlite3ExprListDup(param_1,uVar6,0);
          s = (c_char *)*puVar1;
          *(undefined8 *)(puVar2 + 8) = uVar4;
          if (s == (c_char *)0x0) {
            dest_00 = (____u8)0x0;
          }
          else {
            uVar5 = strlen(s);
            if (param_1 == 0) {
              dest_00 = (____u8)sqlite3Malloc(uVar5 + 1);
            }
            else {
              dest_00 = (____u8)sqlite3DbMallocRawNN(param_1,uVar5 + 1);
            }
            if (dest_00 != (____u8)0x0) {
              memcpyFast(dest_00,s,uVar5 + 1);
            }
          }
          iVar3 = *param_2;
          lVar7 = lVar7 + 1;
          lVar8 = lVar8 + 0x30;
          *(____u8 *)puVar2 = dest_00;
        } while (lVar7 < iVar3);
      }
    }
  }
  return dest;
}

