
void exprCodeBetween(long *param_1,long param_2,undefined4 param_3,code *param_4,undefined4 param_5,
                    undefined8 param_6)

{
  byte bVar1;
  undefined1 uVar2;
  long lVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  int iVar6;
  undefined4 uVar7;
  undefined1 *puVar8;
  undefined1 *puVar9;
  long in_FS_OFFSET;
  undefined1 *puVar10;
  int local_12c;
  undefined1 local_128 [16];
  undefined1 local_118 [16];
  undefined1 local_108 [16];
  undefined1 local_f8 [16];
  undefined8 local_e8;
  undefined1 local_d8 [16];
  undefined1 local_c8 [16];
  undefined1 local_b8 [16];
  undefined1 local_a8 [16];
  undefined8 local_98;
  undefined1 local_88 [16];
  undefined1 local_78 [16];
  undefined1 local_68 [16];
  undefined1 local_58 [16];
  undefined8 local_48;
  long local_40;
  
  lVar3 = *param_1;
  puVar9 = local_88;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  puVar10 = local_d8;
  local_12c = 0;
  local_98 = 0;
  local_48 = 0;
  local_d8 = (undefined1  [16])0x0;
  local_c8 = (undefined1  [16])0x0;
  local_b8 = (undefined1  [16])0x0;
  local_a8 = (undefined1  [16])0x0;
  local_88 = (undefined1  [16])0x0;
  local_78 = (undefined1  [16])0x0;
  local_68 = (undefined1  [16])0x0;
  local_58 = (undefined1  [16])0x0;
  local_128 = (undefined1  [16])0x0;
  local_118 = (undefined1  [16])0x0;
  local_108 = (undefined1  [16])0x0;
  local_e8 = 0;
  local_f8 = (undefined1  [16])0x0;
  if (*(long *)(param_2 + 0x10) == 0) {
    if (*(char *)(lVar3 + 99) != '\0') goto LAB_0047c74c;
    local_128._1_15_ = SUB1615((undefined1  [16])0x0,1);
    local_128[0] = 0x2c;
    local_d8._1_15_ = SUB1615((undefined1  [16])0x0,1);
    local_d8[0] = 0x39;
    local_118._8_8_ = puVar9;
    local_118._0_8_ = puVar10;
    local_88._1_15_ = SUB1615((undefined1  [16])0x0,1);
    local_88[0] = 0x37;
    auVar4._8_8_ = 0;
    auVar4._0_8_ = *(ulong *)(*(long *)(param_2 + 0x20) + 8);
    local_c8 = auVar4 << 0x40;
    auVar5._8_8_ = 0;
    auVar5._0_8_ = *(ulong *)(*(long *)(param_2 + 0x20) + 0x20);
    local_78 = auVar5 << 0x40;
    exprCodeVector(param_1,0,&local_12c);
LAB_0047c8ca:
    puVar8 = (undefined1 *)0x0;
LAB_0047c810:
    iVar6 = local_12c;
    if (param_4 != (code *)0x0) {
      (*param_4)(param_1,local_128,param_3,param_5);
      if (iVar6 != 0) {
        bVar1 = *(byte *)((long)param_1 + 0x1f);
        if (bVar1 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar1 + 1;
          *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200) = iVar6;
        }
      }
      goto LAB_0047c73c;
    }
    *(uint *)(puVar8 + 4) = *(uint *)(puVar8 + 4) | 1;
    sqlite3ExprCodeTarget(param_1,local_128,param_3);
    if (iVar6 != 0) {
      bVar1 = *(byte *)((long)param_1 + 0x1f);
      if (bVar1 < 8) {
        *(byte *)((long)param_1 + 0x1f) = bVar1 + 1;
        *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200) = iVar6;
      }
    }
  }
  else {
    puVar8 = (undefined1 *)
             exprDup(lVar3,*(long *)(param_2 + 0x10),0,0,param_5,param_6,puVar10,puVar9);
    if (*(char *)(lVar3 + 99) == '\0') {
      local_128[0] = 0x2c;
      local_118._8_8_ = puVar9;
      local_118._0_8_ = puVar10;
      local_d8[0] = 0x39;
      local_c8._8_8_ = *(undefined8 *)(*(long *)(param_2 + 0x20) + 8);
      local_c8._0_8_ = puVar8;
      local_88[0] = 0x37;
      local_78._8_8_ = *(undefined8 *)(*(long *)(param_2 + 0x20) + 0x20);
      local_78._0_8_ = puVar8;
      uVar7 = exprCodeVector(param_1,puVar8,&local_12c);
      if (puVar8 == (undefined1 *)0x0) goto LAB_0047c8ca;
      puVar9 = puVar8;
      do {
        while( true ) {
          if ((*(uint *)(puVar9 + 4) & 0x41000) == 0) {
            uVar2 = *puVar9;
            *(uint *)(puVar9 + 4) = *(uint *)(puVar9 + 4) & 0xffffefff;
            *puVar9 = 0xaf;
            puVar9[2] = uVar2;
            *(undefined4 *)(puVar9 + 0x2c) = uVar7;
            goto LAB_0047c810;
          }
          if ((*(uint *)(puVar9 + 4) & 0x40000) != 0) break;
          puVar9 = *(undefined1 **)(puVar9 + 0x10);
          if (puVar9 == (undefined1 *)0x0) goto LAB_0047c810;
        }
        puVar9 = *(undefined1 **)(*(long *)(puVar9 + 0x20) + 8);
      } while (puVar9 != (undefined1 *)0x0);
      goto LAB_0047c810;
    }
LAB_0047c73c:
    if (puVar8 == (undefined1 *)0x0) goto LAB_0047c74c;
  }
  sqlite3ExprDeleteNN(lVar3,puVar8);
LAB_0047c74c:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

