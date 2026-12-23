
uchar * __cdecl memcpyFast(uchar *param_1,uchar *param_2,uint param_3)

{
  uchar *puVar1;
  uchar *puVar2;
  uchar uVar3;
  uchar uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  undefined4 uVar13;
  undefined4 uVar14;
  undefined4 uVar15;
  uint uVar16;
  int iVar17;
  
  if (param_3 < 0x10) {
    if (param_3 < 4) {
      if (param_3 != 0) {
        uVar3 = param_2[param_3 >> 1];
        uVar4 = param_2[param_3 - 1];
        *param_1 = *param_2;
        param_1[param_3 >> 1] = uVar3;
        param_1[param_3 - 1] = uVar4;
      }
    }
    else {
      uVar16 = param_3 >> 1 & 4;
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)(param_1 + uVar16) = *(undefined4 *)(param_2 + uVar16);
      iVar17 = (param_3 - 4) - uVar16;
      uVar5 = *(undefined4 *)(param_2 + (param_3 - 4));
      *(undefined4 *)(param_1 + iVar17) = *(undefined4 *)(param_2 + iVar17);
      *(undefined4 *)(param_1 + (param_3 - 4)) = uVar5;
    }
  }
  else {
    if (param_3 < 0x40) {
      uVar5 = *(undefined4 *)(param_2 + 4);
      uVar6 = *(undefined4 *)(param_2 + 8);
      uVar7 = *(undefined4 *)(param_2 + 0xc);
      uVar16 = param_3 >> 1 & 0x10;
      iVar17 = (param_3 - 0x10) - uVar16;
      puVar1 = param_2 + uVar16;
      uVar8 = *(undefined4 *)puVar1;
      uVar9 = *(undefined4 *)(puVar1 + 4);
      uVar10 = *(undefined4 *)(puVar1 + 8);
      uVar11 = *(undefined4 *)(puVar1 + 0xc);
      puVar1 = param_2 + iVar17;
      uVar12 = *(undefined4 *)puVar1;
      uVar13 = *(undefined4 *)(puVar1 + 4);
      uVar14 = *(undefined4 *)(puVar1 + 8);
      uVar15 = *(undefined4 *)(puVar1 + 0xc);
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)(param_1 + 4) = uVar5;
      *(undefined4 *)(param_1 + 8) = uVar6;
      *(undefined4 *)(param_1 + 0xc) = uVar7;
      puVar1 = param_1 + uVar16;
      *(undefined4 *)puVar1 = uVar8;
      *(undefined4 *)(puVar1 + 4) = uVar9;
      *(undefined4 *)(puVar1 + 8) = uVar10;
      *(undefined4 *)(puVar1 + 0xc) = uVar11;
      puVar1 = param_1 + iVar17;
      *(undefined4 *)puVar1 = uVar12;
      *(undefined4 *)(puVar1 + 4) = uVar13;
      *(undefined4 *)(puVar1 + 8) = uVar14;
      *(undefined4 *)(puVar1 + 0xc) = uVar15;
    }
    else {
      uVar5 = *(undefined4 *)(param_2 + 4);
      uVar6 = *(undefined4 *)(param_2 + 8);
      uVar7 = *(undefined4 *)(param_2 + 0xc);
      iVar17 = 0x10 - ((uint)param_2 & 0xf);
      uVar16 = param_3 - iVar17 >> 4;
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)(param_1 + 4) = uVar5;
      *(undefined4 *)(param_1 + 8) = uVar6;
      *(undefined4 *)(param_1 + 0xc) = uVar7;
      do {
        puVar1 = param_2 + iVar17;
        uVar5 = *(undefined4 *)(puVar1 + 4);
        uVar6 = *(undefined4 *)(puVar1 + 8);
        uVar7 = *(undefined4 *)(puVar1 + 0xc);
        puVar2 = param_1 + iVar17;
        *(undefined4 *)puVar2 = *(undefined4 *)puVar1;
        *(undefined4 *)(puVar2 + 4) = uVar5;
        *(undefined4 *)(puVar2 + 8) = uVar6;
        *(undefined4 *)(puVar2 + 0xc) = uVar7;
        iVar17 = iVar17 + 0x10;
        uVar16 = uVar16 - 1;
      } while (uVar16 != 0);
    }
    puVar1 = param_2 + (param_3 - 0x10);
    uVar5 = *(undefined4 *)(puVar1 + 4);
    uVar6 = *(undefined4 *)(puVar1 + 8);
    uVar7 = *(undefined4 *)(puVar1 + 0xc);
    puVar2 = param_1 + (param_3 - 0x10);
    *(undefined4 *)puVar2 = *(undefined4 *)puVar1;
    *(undefined4 *)(puVar2 + 4) = uVar5;
    *(undefined4 *)(puVar2 + 8) = uVar6;
    *(undefined4 *)(puVar2 + 0xc) = uVar7;
  }
  return param_1;
}

