
void sqlite3SelectAddColumnTypeAndCollation
               (long *param_1,long param_2,long param_3,undefined1 param_4)

{
  long lVar1;
  undefined8 uVar2;
  char *__s;
  char cVar3;
  undefined8 *puVar4;
  char *__s_00;
  size_t sVar5;
  ulong uVar6;
  long lVar7;
  long lVar8;
  long *plVar9;
  undefined8 *puVar10;
  int iVar11;
  long in_FS_OFFSET;
  undefined1 local_78 [16];
  undefined1 local_68 [16];
  undefined1 local_58 [16];
  undefined8 local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar1 = *param_1;
  if (*(char *)(lVar1 + 99) == '\0') {
    local_48 = 0;
    local_68 = (undefined1  [16])0x0;
    local_78._8_8_ = 0;
    local_78._0_8_ = *(ulong *)(param_3 + 0x28);
    local_78 = local_78 << 0x40;
    local_58 = (undefined1  [16])0x0;
    if (0 < *(short *)(param_2 + 0x36)) {
      iVar11 = 0;
      plVar9 = *(long **)(param_2 + 8);
      puVar10 = (undefined8 *)(*(long *)(param_3 + 0x20) + 8);
      do {
        uVar2 = *puVar10;
        *(uint *)(param_2 + 0x30) =
             *(uint *)(param_2 + 0x30) | *(ushort *)((long)plVar9 + 0xe) & 0x62;
        __s_00 = (char *)columnTypeImpl(local_78,uVar2);
        cVar3 = sqlite3ExprAffinity(uVar2);
        *(char *)((long)plVar9 + 9) = cVar3;
        if (__s_00 != (char *)0x0) {
          sVar5 = strlen(__s_00);
          __s = (char *)*plVar9;
          uVar6 = (ulong)((uint)sVar5 & 0x3fffffff);
          if (__s == (char *)0x0) {
            lVar7 = sqlite3DbRealloc(lVar1,0,uVar6 + 2);
            lVar8 = 1;
            if (lVar7 != 0) {
LAB_004312ee:
              *plVar9 = lVar7;
              memcpy((void *)(lVar7 + lVar8),__s_00,uVar6 + 1);
              *(ushort *)((long)plVar9 + 0xe) = *(ushort *)((long)plVar9 + 0xe) | 4;
              cVar3 = *(char *)((long)plVar9 + 9);
              goto LAB_0043130e;
            }
          }
          else {
            sVar5 = strlen(__s);
            lVar7 = sqlite3DbRealloc(lVar1,__s,uVar6 + 2 + (ulong)((uint)sVar5 & 0x3fffffff));
            if (lVar7 != 0) {
              lVar8 = (long)(int)(((uint)sVar5 & 0x3fffffff) + 1);
              goto LAB_004312ee;
            }
            sqlite3DbFreeNN(lVar1,__s);
          }
          *(ushort *)((long)plVar9 + 0xe) = *(ushort *)((long)plVar9 + 0xe) & 0xfdfb;
          cVar3 = *(char *)((long)plVar9 + 9);
          *plVar9 = 0;
        }
LAB_0043130e:
        if (cVar3 < 'A') {
          *(undefined1 *)((long)plVar9 + 9) = param_4;
        }
        puVar4 = (undefined8 *)sqlite3ExprCollSeq(param_1,uVar2);
        if (puVar4 != (undefined8 *)0x0) {
          sqlite3ColumnSetColl(lVar1,plVar9,*puVar4);
        }
        iVar11 = iVar11 + 1;
        plVar9 = plVar9 + 2;
        puVar10 = puVar10 + 3;
      } while (iVar11 < *(short *)(param_2 + 0x36));
    }
    *(undefined2 *)(param_2 + 0x3c) = 1;
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

