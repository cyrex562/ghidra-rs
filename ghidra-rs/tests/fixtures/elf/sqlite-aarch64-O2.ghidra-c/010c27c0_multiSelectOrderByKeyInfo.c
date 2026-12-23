
undefined4 * multiSelectOrderByKeyInfo(long *param_1,long param_2)

{
  ____u8 dest;
  ulong len;
  undefined1 uVar1;
  uint uVar2;
  long lVar3;
  undefined4 *puVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  long lVar7;
  ulong uVar8;
  uint uVar9;
  usize uVar10;
  undefined8 *puVar11;
  uint *puVar12;
  c_char *s;
  
  puVar12 = *(uint **)(param_2 + 0x48);
  if (puVar12 == (uint *)0x0) {
    uVar9 = 0;
  }
  else {
    uVar9 = *puVar12;
  }
  lVar3 = *param_1;
  uVar10 = (usize)(int)(uVar9 * 9 + 10);
  puVar4 = (undefined4 *)sqlite3DbMallocRawNN(lVar3,uVar10 + 0x28);
  if (puVar4 == (undefined4 *)0x0) {
    if ((*(char *)(lVar3 + 99) == '\0') && (*(char *)(lVar3 + 100) == '\0')) {
      *(undefined1 *)(lVar3 + 99) = 1;
      if (0 < *(int *)(lVar3 + 0xdc)) {
        *(undefined4 *)(lVar3 + 400) = 1;
      }
      *(undefined2 *)(lVar3 + 0x19c) = 0;
      *(int *)(lVar3 + 0x198) = *(int *)(lVar3 + 0x198) + 1;
      if (*(long *)(lVar3 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(lVar3 + 0x158) + 0x18) = 7;
      }
    }
  }
  else {
    *(short *)((long)puVar4 + 6) = (short)uVar9 + 1;
    uVar1 = *(undefined1 *)(lVar3 + 0x60);
    *(short *)(puVar4 + 2) = (short)(uVar9 + 2);
    *(undefined1 *)(puVar4 + 1) = uVar1;
    *(long *)(puVar4 + 4) = lVar3;
    *(undefined4 **)(puVar4 + 6) = puVar4 + (long)(int)(uVar9 + 2) * 2 + 8;
    *puVar4 = 1;
    fastMemset((____u8)(puVar4 + 10),0,uVar10);
    if (0 < (int)uVar9) {
      uVar8 = 0;
      do {
        puVar11 = *(undefined8 **)(puVar12 + 2);
        if ((*(byte *)((long)puVar11 + 5) & 1) == 0) {
          puVar5 = (undefined8 *)multiSelectCollSeq(param_1,param_2,(ushort)puVar12[7] - 1);
          if (puVar5 == (undefined8 *)0x0) {
            puVar5 = *(undefined8 **)(lVar3 + 0x10);
            s = (c_char *)*puVar5;
          }
          else {
            s = (c_char *)*puVar5;
          }
          if (s != (c_char *)0x0) {
            uVar10 = strlen(s);
            len = uVar10 & 0x3fffffff;
            if ((len != 0) &&
               (puVar6 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,len + 0x49),
               puVar6 != (undefined8 *)0x0)) {
              puVar6[8] = 0;
              puVar6[1] = 0;
              *puVar6 = 0;
              puVar6[3] = 0;
              puVar6[2] = 0;
              *(undefined1 *)puVar6 = 0x70;
              puVar6[5] = 0;
              puVar6[4] = 0;
              puVar6[7] = 0;
              puVar6[6] = 0;
              *(undefined2 *)((long)puVar6 + 0x32) = 0xffff;
              dest = (____u8)(puVar6 + 9);
              puVar6[1] = dest;
              memcpyFast(dest,s,len);
              puVar6[2] = puVar11;
              dest[len] = 0;
              *(undefined4 *)(puVar6 + 5) = 1;
              *(undefined4 *)((long)puVar6 + 4) = 0x1100;
              puVar11 = puVar6;
            }
          }
          *(undefined8 **)(puVar12 + 2) = puVar11;
        }
        else {
          puVar5 = (undefined8 *)sqlite3ExprCollSeq(param_1,puVar11);
        }
        lVar7 = *(long *)(puVar4 + 6);
        uVar2 = puVar12[6];
        *(undefined8 **)(puVar4 + uVar8 * 2 + 8) = puVar5;
        *(char *)(lVar7 + uVar8) = (char)uVar2;
        uVar8 = uVar8 + 1;
        puVar12 = puVar12 + 6;
      } while (uVar9 != uVar8);
    }
  }
  return puVar4;
}

