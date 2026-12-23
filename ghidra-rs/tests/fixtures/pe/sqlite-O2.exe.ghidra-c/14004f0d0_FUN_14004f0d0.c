
longlong FUN_14004f0d0(longlong param_1,byte *param_2,longlong param_3)

{
  uint uVar1;
  byte *pbVar2;
  longlong lVar3;
  uint *puVar4;
  longlong lVar5;
  byte bVar6;
  uint uVar7;
  longlong lVar8;
  uint *puVar9;
  
  if ((int)*(uint *)(param_1 + 0x28) < 1) {
    return 0;
  }
  uVar7 = 0;
LAB_14004f12a:
  lVar8 = (ulonglong)(uVar7 ^ uVar7 < 2) * 0x20;
  lVar5 = *(longlong *)(*(longlong *)(param_1 + 0x20) + 0x18 + lVar8);
  if (param_3 != 0) {
    lVar3 = 0;
    do {
      bVar6 = *(byte *)(*(longlong *)(lVar8 + *(longlong *)(param_1 + 0x20)) + lVar3);
      if (bVar6 == *(byte *)(param_3 + lVar3)) {
        if ((ulonglong)bVar6 == 0) break;
      }
      else if ((&DAT_1400fd2b0)[bVar6] != (&DAT_1400fd2b0)[*(byte *)(param_3 + lVar3)]) {
        if (uVar7 != uVar7 < 2) goto LAB_14004f11d;
        lVar8 = 0;
        goto LAB_14004f213;
      }
      lVar3 = lVar3 + 1;
    } while( true );
  }
LAB_14004f188:
  puVar9 = (uint *)(lVar5 + 0x20);
  if (*(longlong *)(lVar5 + 0x30) == 0) {
    puVar4 = (uint *)(lVar5 + 0x24);
  }
  else {
    bVar6 = *param_2;
    uVar1 = 0;
    if (bVar6 != 0) {
      pbVar2 = param_2;
      do {
        pbVar2 = pbVar2 + 1;
        uVar1 = ((byte)(&DAT_1400fd2b0)[bVar6] + uVar1) * -0x61c8864f;
        bVar6 = *pbVar2;
      } while (bVar6 != 0);
    }
    puVar4 = (uint *)(*(longlong *)(lVar5 + 0x30) + ((ulonglong)uVar1 % (ulonglong)*puVar9) * 0x10);
    puVar9 = puVar4;
  }
  uVar1 = *puVar4;
  puVar4 = (uint *)&DAT_14011eb38;
  if (uVar1 != 0) {
    puVar4 = puVar9 + 2;
LAB_14004f24d:
    puVar4 = *(uint **)puVar4;
    uVar1 = uVar1 - 1;
    lVar5 = 0;
    do {
      bVar6 = *(byte *)(*(longlong *)(puVar4 + 6) + lVar5);
      if (bVar6 == param_2[lVar5]) {
        if ((ulonglong)bVar6 == 0) break;
      }
      else if ((&DAT_1400fd2b0)[bVar6] != (&DAT_1400fd2b0)[param_2[lVar5]]) goto LAB_14004f290;
      lVar5 = lVar5 + 1;
    } while( true );
  }
  goto LAB_14004f110;
LAB_14004f213:
  bVar6 = (&DAT_1400ff83a)[lVar8];
  if (bVar6 == *(byte *)(param_3 + lVar8)) {
    if ((ulonglong)bVar6 == 0) goto LAB_14004f188;
  }
  else if ((&DAT_1400fd2b0)[bVar6] != (&DAT_1400fd2b0)[*(byte *)(param_3 + lVar8)])
  goto LAB_14004f11d;
  lVar8 = lVar8 + 1;
  goto LAB_14004f213;
LAB_14004f290:
  if (uVar1 == 0) goto code_r0x00014004f294;
  goto LAB_14004f24d;
code_r0x00014004f294:
  puVar4 = (uint *)&DAT_14011eb38;
LAB_14004f110:
  if (*(longlong *)(puVar4 + 4) != 0) {
    return *(longlong *)(puVar4 + 4);
  }
LAB_14004f11d:
  uVar7 = uVar7 + 1;
  if (uVar7 == *(uint *)(param_1 + 0x28)) {
    return 0;
  }
  goto LAB_14004f12a;
}

