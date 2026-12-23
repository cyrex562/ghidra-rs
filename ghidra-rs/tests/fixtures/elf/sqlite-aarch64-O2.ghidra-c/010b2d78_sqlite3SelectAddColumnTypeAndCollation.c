
void sqlite3SelectAddColumnTypeAndCollation
               (long *param_1,long param_2,long param_3,undefined1 param_4)

{
  byte bVar1;
  c_char *s;
  usize uVar2;
  usize uVar3;
  long lVar4;
  undefined8 *puVar5;
  ushort uVar6;
  undefined8 *puVar7;
  ulong uVar8;
  long lVar9;
  long *plVar10;
  undefined8 uVar11;
  c_char *s_00;
  long lVar12;
  undefined8 local_a0;
  undefined8 uStack_98;
  undefined8 uStack_90;
  undefined8 uStack_88;
  undefined8 local_80;
  undefined8 uStack_78;
  undefined8 local_70;
  
  lVar9 = *param_1;
  if (*(char *)(lVar9 + 99) == '\0') {
    uStack_98 = *(undefined8 *)(param_3 + 0x28);
    local_70 = 0;
    local_a0 = 0;
    uStack_88 = 0;
    uStack_90 = 0;
    uStack_78 = 0;
    local_80 = 0;
    if (0 < *(short *)(param_2 + 0x36)) {
      plVar10 = *(long **)(param_2 + 8);
      lVar12 = 0;
      puVar7 = (undefined8 *)(*(long *)(param_3 + 0x20) + 8);
      do {
        uVar11 = *puVar7;
        *(uint *)(param_2 + 0x30) =
             *(uint *)(param_2 + 0x30) | *(ushort *)((long)plVar10 + 0xe) & 0x62;
        s = (c_char *)columnTypeImpl(&local_a0,uVar11);
        bVar1 = sqlite3ExprAffinity(uVar11);
        *(byte *)((long)plVar10 + 9) = bVar1;
        if (s != (c_char *)0x0) {
          uVar2 = strlen(s);
          s_00 = (c_char *)*plVar10;
          if (s_00 == (c_char *)0x0) {
            uVar8 = 0;
          }
          else {
            uVar3 = strlen(s_00);
            uVar8 = uVar3 & 0x3fffffff;
          }
          lVar4 = sqlite3DbReallocOrFree(lVar9,s_00,(uVar2 & 0x3fffffff) + uVar8 + 2);
          *plVar10 = lVar4;
          if (lVar4 == 0) {
            uVar6 = *(ushort *)((long)plVar10 + 0xe) & 0xfdfb;
          }
          else {
            memcpyFast((____u8)(lVar4 + uVar8 + 1),s,(uVar2 & 0x3fffffff) + 1);
            uVar6 = *(ushort *)((long)plVar10 + 0xe) | 4;
          }
          bVar1 = *(byte *)((long)plVar10 + 9);
          *(ushort *)((long)plVar10 + 0xe) = uVar6;
        }
        if (bVar1 < 0x41) {
          *(undefined1 *)((long)plVar10 + 9) = param_4;
        }
        puVar5 = (undefined8 *)sqlite3ExprCollSeq(param_1,uVar11);
        if (puVar5 != (undefined8 *)0x0) {
          sqlite3ColumnSetColl(lVar9,plVar10,*puVar5);
        }
        lVar12 = lVar12 + 1;
        plVar10 = plVar10 + 2;
        puVar7 = puVar7 + 3;
      } while (lVar12 < *(short *)(param_2 + 0x36));
    }
    *(undefined2 *)(param_2 + 0x3c) = 1;
  }
  return;
}

