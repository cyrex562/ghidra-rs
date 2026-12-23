
void FUN_140028530(longlong *param_1)

{
  uint uVar1;
  undefined1 *puVar2;
  undefined1 *puVar3;
  undefined1 *puVar4;
  undefined1 *puVar5;
  longlong lVar6;
  undefined1 *puVar7;
  undefined1 *puVar8;
  undefined1 local_160 [32];
  undefined1 *local_140;
  undefined1 *local_118;
  longlong alStack_110 [30];
  undefined1 *puStack_20;
  
  puVar2 = (undefined1 *)*param_1;
  if (puVar2 == (undefined1 *)0x0) {
    alStack_110[0x1d] = 0;
    puStack_20 = (undefined1 *)0x0;
    alStack_110[0x1b] = 0;
    alStack_110[0x1c] = 0;
    alStack_110[0x19] = 0;
    alStack_110[0x1a] = 0;
    alStack_110[0x17] = 0;
    alStack_110[0x18] = 0;
    alStack_110[0x15] = 0;
    alStack_110[0x16] = 0;
    alStack_110[0x13] = 0;
    alStack_110[0x14] = 0;
    alStack_110[0x11] = 0;
    alStack_110[0x12] = 0;
    alStack_110[0xf] = 0;
    alStack_110[0x10] = 0;
    alStack_110[0xd] = 0;
    alStack_110[0xe] = 0;
    alStack_110[0xb] = 0;
    alStack_110[0xc] = 0;
    alStack_110[9] = 0;
    alStack_110[10] = 0;
    alStack_110[7] = 0;
    alStack_110[8] = 0;
    alStack_110[5] = 0;
    alStack_110[6] = 0;
    alStack_110[3] = 0;
    alStack_110[4] = 0;
    alStack_110[1] = 0;
    alStack_110[2] = 0;
    local_118 = (undefined1 *)0x0;
    alStack_110[0] = 0;
    local_118 = (undefined1 *)0x0;
  }
  else {
    puVar3 = puVar2;
    do {
      puVar7 = *(undefined1 **)(puVar3 + 0x38);
      *(undefined1 **)(puVar3 + 0x20) = puVar7;
      puVar3 = puVar7;
    } while (puVar7 != (undefined1 *)0x0);
    alStack_110[0x1d] = 0;
    puStack_20 = (undefined1 *)0x0;
    alStack_110[0x1b] = 0;
    alStack_110[0x1c] = 0;
    alStack_110[0x19] = 0;
    alStack_110[0x1a] = 0;
    alStack_110[0x17] = 0;
    alStack_110[0x18] = 0;
    alStack_110[0x15] = 0;
    alStack_110[0x16] = 0;
    alStack_110[0x13] = 0;
    alStack_110[0x14] = 0;
    alStack_110[0x11] = 0;
    alStack_110[0x12] = 0;
    alStack_110[0xf] = 0;
    alStack_110[0x10] = 0;
    alStack_110[0xd] = 0;
    alStack_110[0xe] = 0;
    alStack_110[0xb] = 0;
    alStack_110[0xc] = 0;
    alStack_110[9] = 0;
    alStack_110[10] = 0;
    alStack_110[7] = 0;
    alStack_110[8] = 0;
    alStack_110[5] = 0;
    alStack_110[6] = 0;
    alStack_110[3] = 0;
    alStack_110[4] = 0;
    alStack_110[1] = 0;
    alStack_110[2] = 0;
    local_118 = (undefined1 *)0x0;
    alStack_110[0] = 0;
    do {
      puVar3 = *(undefined1 **)(puVar2 + 0x20);
      *(undefined8 *)(puVar2 + 0x20) = 0;
      lVar6 = 0;
      do {
        if ((undefined1 *)alStack_110[lVar6 + -1] == (undefined1 *)0x0) {
          alStack_110[lVar6 + -1] = (longlong)puVar2;
          goto joined_r0x0001400285c8;
        }
        puVar7 = local_160;
        puVar8 = (undefined1 *)alStack_110[lVar6 + -1];
        do {
          puVar5 = puVar8;
          uVar1 = *(uint *)(puVar5 + 0x30);
          puVar8 = puVar2;
          while (puVar2 = puVar8, *(uint *)(puVar2 + 0x30) <= uVar1) {
            *(undefined1 **)(puVar7 + 0x20) = puVar2;
            puVar8 = *(undefined1 **)(puVar2 + 0x20);
            puVar7 = puVar2;
            if (*(undefined1 **)(puVar2 + 0x20) == (undefined1 *)0x0) {
              puVar4 = puVar5;
              puVar5 = puVar2;
              goto LAB_140028646;
            }
          }
          *(undefined1 **)(puVar7 + 0x20) = puVar5;
          puVar4 = puVar2;
          puVar7 = puVar5;
          puVar8 = *(undefined1 **)(puVar5 + 0x20);
        } while (*(undefined1 **)(puVar5 + 0x20) != (undefined1 *)0x0);
LAB_140028646:
        *(undefined1 **)(puVar5 + 0x20) = puVar4;
        alStack_110[lVar6 + -1] = 0;
        lVar6 = lVar6 + 1;
        puVar2 = local_140;
      } while (lVar6 != 0x1f);
      puVar7 = local_160;
      do {
        puVar8 = puStack_20;
        uVar1 = *(uint *)(puVar8 + 0x30);
        puVar5 = puVar2;
        while (puVar2 = puVar5, *(uint *)(puVar2 + 0x30) <= uVar1) {
          *(undefined1 **)(puVar7 + 0x20) = puVar2;
          puVar7 = puVar2;
          puVar5 = *(undefined1 **)(puVar2 + 0x20);
          if (*(undefined1 **)(puVar2 + 0x20) == (undefined1 *)0x0) {
            puVar5 = puVar8;
            puVar8 = puVar2;
            goto LAB_1400286c6;
          }
        }
        *(undefined1 **)(puVar7 + 0x20) = puVar8;
        puVar5 = puVar2;
        puVar7 = puVar8;
        puStack_20 = *(undefined1 **)(puVar8 + 0x20);
      } while (*(undefined1 **)(puVar8 + 0x20) != (undefined1 *)0x0);
LAB_1400286c6:
      *(undefined1 **)(puVar8 + 0x20) = puVar5;
      puStack_20 = local_140;
joined_r0x0001400285c8:
      puVar2 = puVar3;
    } while (puVar3 != (undefined1 *)0x0);
  }
  lVar6 = 1;
  do {
    puVar2 = (undefined1 *)alStack_110[lVar6 + -1];
    if (puVar2 != (undefined1 *)0x0) {
      if (local_118 == (undefined1 *)0x0) {
        local_118 = puVar2;
      }
      else {
        puVar3 = local_160;
        do {
          puVar7 = local_118;
          uVar1 = *(uint *)(puVar7 + 0x30);
          puVar8 = puVar2;
          while (puVar2 = puVar8, *(uint *)(puVar2 + 0x30) <= uVar1) {
            *(undefined1 **)(puVar3 + 0x20) = puVar2;
            puVar3 = puVar2;
            puVar8 = *(undefined1 **)(puVar2 + 0x20);
            if (*(undefined1 **)(puVar2 + 0x20) == (undefined1 *)0x0) {
              puVar8 = puVar7;
              puVar7 = puVar2;
              goto LAB_1400287c6;
            }
          }
          *(undefined1 **)(puVar3 + 0x20) = puVar7;
          local_118 = *(undefined1 **)(puVar7 + 0x20);
          puVar8 = puVar2;
          puVar3 = puVar7;
        } while (*(undefined1 **)(puVar7 + 0x20) != (undefined1 *)0x0);
LAB_1400287c6:
        *(undefined1 **)(puVar7 + 0x20) = puVar8;
        local_118 = local_140;
      }
    }
    lVar6 = lVar6 + 1;
    if (lVar6 == 0x20) {
      return;
    }
  } while( true );
}

