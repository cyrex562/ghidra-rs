
void sqlite3PcacheDirtyList(undefined8 *param_1)

{
  uint uVar1;
  undefined1 *puVar2;
  undefined1 *puVar3;
  undefined1 *puVar4;
  undefined1 *puVar5;
  undefined1 *puVar6;
  long lVar7;
  undefined1 *puVar8;
  undefined1 *local_160 [33];
  undefined1 auStack_58 [32];
  undefined1 *local_38;
  
  puVar3 = (undefined1 *)*param_1;
  if (puVar3 == (undefined1 *)0x0) {
    puVar2 = (undefined1 *)0x0;
    local_160[1] = (undefined1 *)0x0;
    local_160[0] = (undefined1 *)0x0;
    local_160[3] = (undefined1 *)0x0;
    local_160[2] = (undefined1 *)0x0;
    local_160[5] = (undefined1 *)0x0;
    local_160[4] = (undefined1 *)0x0;
    local_160[7] = (undefined1 *)0x0;
    local_160[6] = (undefined1 *)0x0;
    local_160[9] = (undefined1 *)0x0;
    local_160[8] = (undefined1 *)0x0;
    local_160[0xb] = (undefined1 *)0x0;
    local_160[10] = (undefined1 *)0x0;
    local_160[0xd] = (undefined1 *)0x0;
    local_160[0xc] = (undefined1 *)0x0;
    local_160[0xf] = (undefined1 *)0x0;
    local_160[0xe] = (undefined1 *)0x0;
    local_160[0x11] = (undefined1 *)0x0;
    local_160[0x10] = (undefined1 *)0x0;
    local_160[0x13] = (undefined1 *)0x0;
    local_160[0x12] = (undefined1 *)0x0;
    local_160[0x15] = (undefined1 *)0x0;
    local_160[0x14] = (undefined1 *)0x0;
    local_160[0x17] = (undefined1 *)0x0;
    local_160[0x16] = (undefined1 *)0x0;
    local_160[0x19] = (undefined1 *)0x0;
    local_160[0x18] = (undefined1 *)0x0;
    local_160[0x1b] = (undefined1 *)0x0;
    local_160[0x1a] = (undefined1 *)0x0;
    local_160[0x1d] = (undefined1 *)0x0;
    local_160[0x1c] = (undefined1 *)0x0;
    local_160[0x1f] = (undefined1 *)0x0;
    local_160[0x1e] = (undefined1 *)0x0;
  }
  else {
    puVar2 = puVar3;
    do {
      puVar4 = *(undefined1 **)(puVar2 + 0x38);
      *(undefined1 **)(puVar2 + 0x20) = puVar4;
      puVar2 = puVar4;
    } while (puVar4 != (undefined1 *)0x0);
    local_160[1] = (undefined1 *)0x0;
    local_160[0] = (undefined1 *)0x0;
    local_160[3] = (undefined1 *)0x0;
    local_160[2] = (undefined1 *)0x0;
    local_160[5] = (undefined1 *)0x0;
    local_160[4] = (undefined1 *)0x0;
    local_160[7] = (undefined1 *)0x0;
    local_160[6] = (undefined1 *)0x0;
    local_160[9] = (undefined1 *)0x0;
    local_160[8] = (undefined1 *)0x0;
    local_160[0xb] = (undefined1 *)0x0;
    local_160[10] = (undefined1 *)0x0;
    local_160[0xd] = (undefined1 *)0x0;
    local_160[0xc] = (undefined1 *)0x0;
    local_160[0xf] = (undefined1 *)0x0;
    local_160[0xe] = (undefined1 *)0x0;
    local_160[0x11] = (undefined1 *)0x0;
    local_160[0x10] = (undefined1 *)0x0;
    local_160[0x13] = (undefined1 *)0x0;
    local_160[0x12] = (undefined1 *)0x0;
    local_160[0x15] = (undefined1 *)0x0;
    local_160[0x14] = (undefined1 *)0x0;
    local_160[0x17] = (undefined1 *)0x0;
    local_160[0x16] = (undefined1 *)0x0;
    local_160[0x19] = (undefined1 *)0x0;
    local_160[0x18] = (undefined1 *)0x0;
    local_160[0x1b] = (undefined1 *)0x0;
    local_160[0x1a] = (undefined1 *)0x0;
    local_160[0x1d] = (undefined1 *)0x0;
    local_160[0x1c] = (undefined1 *)0x0;
    local_160[0x1f] = (undefined1 *)0x0;
    local_160[0x1e] = (undefined1 *)0x0;
    do {
      puVar4 = *(undefined1 **)(puVar3 + 0x20);
      lVar7 = 0;
      *(undefined8 *)(puVar3 + 0x20) = 0;
      do {
        if (local_160[lVar7] == (undefined1 *)0x0) {
          local_160[lVar7] = puVar3;
          puVar2 = local_160[0];
          goto joined_r0x01056c50;
        }
        puVar2 = auStack_58;
        puVar8 = local_160[lVar7];
        do {
          puVar6 = puVar8;
          uVar1 = *(uint *)(puVar6 + 0x30);
          puVar8 = puVar3;
          while (puVar3 = puVar8, *(uint *)(puVar3 + 0x30) <= uVar1) {
            *(undefined1 **)(puVar2 + 0x20) = puVar3;
            puVar2 = puVar3;
            puVar8 = *(undefined1 **)(puVar3 + 0x20);
            if (*(undefined1 **)(puVar3 + 0x20) == (undefined1 *)0x0) {
              puVar5 = puVar6;
              puVar6 = puVar3;
              goto LAB_01056cc0;
            }
          }
          *(undefined1 **)(puVar2 + 0x20) = puVar6;
          puVar5 = puVar3;
          puVar2 = puVar6;
          puVar8 = *(undefined1 **)(puVar6 + 0x20);
        } while (*(undefined1 **)(puVar6 + 0x20) != (undefined1 *)0x0);
LAB_01056cc0:
        *(undefined1 **)(puVar6 + 0x20) = puVar5;
        local_160[lVar7] = (undefined1 *)0x0;
        lVar7 = lVar7 + 1;
        puVar3 = local_38;
      } while (lVar7 != 0x1f);
      puVar2 = auStack_58;
      do {
        puVar8 = local_160[0x1f];
        uVar1 = *(uint *)(puVar8 + 0x30);
        puVar6 = puVar3;
        while (puVar3 = puVar6, *(uint *)(puVar3 + 0x30) <= uVar1) {
          *(undefined1 **)(puVar2 + 0x20) = puVar3;
          puVar2 = puVar3;
          puVar6 = *(undefined1 **)(puVar3 + 0x20);
          if (*(undefined1 **)(puVar3 + 0x20) == (undefined1 *)0x0) {
            puVar6 = puVar8;
            puVar8 = puVar3;
            goto LAB_01056d30;
          }
        }
        *(undefined1 **)(puVar2 + 0x20) = puVar8;
        puVar6 = puVar3;
        puVar2 = puVar8;
        local_160[0x1f] = *(undefined1 **)(puVar8 + 0x20);
      } while (*(undefined1 **)(puVar8 + 0x20) != (undefined1 *)0x0);
LAB_01056d30:
      *(undefined1 **)(puVar8 + 0x20) = puVar6;
      local_160[0x1f] = local_38;
      puVar2 = local_160[0];
joined_r0x01056c50:
      puVar3 = puVar4;
      local_160[0] = puVar2;
    } while (puVar4 != (undefined1 *)0x0);
  }
  lVar7 = 1;
  do {
    puVar3 = local_160[lVar7];
    if (puVar3 != (undefined1 *)0x0) {
      if (puVar2 == (undefined1 *)0x0) {
        puVar2 = puVar3;
      }
      else {
        puVar4 = auStack_58;
        do {
          puVar8 = puVar2;
          uVar1 = *(uint *)(puVar8 + 0x30);
          puVar2 = puVar3;
          while (puVar3 = puVar2, *(uint *)(puVar3 + 0x30) <= uVar1) {
            *(undefined1 **)(puVar4 + 0x20) = puVar3;
            puVar4 = puVar3;
            puVar2 = *(undefined1 **)(puVar3 + 0x20);
            if (*(undefined1 **)(puVar3 + 0x20) == (undefined1 *)0x0) {
              puVar6 = puVar8;
              puVar8 = puVar3;
              goto LAB_01056dec;
            }
          }
          *(undefined1 **)(puVar4 + 0x20) = puVar8;
          puVar2 = *(undefined1 **)(puVar8 + 0x20);
          puVar6 = puVar3;
          puVar4 = puVar8;
        } while (*(undefined1 **)(puVar8 + 0x20) != (undefined1 *)0x0);
LAB_01056dec:
        *(undefined1 **)(puVar8 + 0x20) = puVar6;
        puVar2 = local_38;
      }
    }
    lVar7 = lVar7 + 1;
    if (lVar7 == 0x20) {
      return;
    }
  } while( true );
}

