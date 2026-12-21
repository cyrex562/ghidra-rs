
void __cdecl FUN_10003460(undefined4 *param_1,undefined4 *param_2,uint param_3)

{
  undefined4 *puVar1;
  undefined4 *puVar2;
  undefined1 uVar3;
  undefined1 uVar4;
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
        uVar3 = *(undefined1 *)((int)param_2 + (param_3 >> 1));
        uVar4 = *(undefined1 *)((int)param_2 + (param_3 - 1));
        *(undefined1 *)param_1 = *(undefined1 *)param_2;
        *(undefined1 *)((int)param_1 + (param_3 >> 1)) = uVar3;
        *(undefined1 *)((int)param_1 + (param_3 - 1)) = uVar4;
      }
    }
    else {
      uVar16 = param_3 >> 1 & 4;
      *param_1 = *param_2;
      *(undefined4 *)((int)param_1 + uVar16) = *(undefined4 *)((int)param_2 + uVar16);
      iVar17 = (param_3 - 4) - uVar16;
      uVar5 = *(undefined4 *)((int)param_2 + (param_3 - 4));
      *(undefined4 *)((int)param_1 + iVar17) = *(undefined4 *)((int)param_2 + iVar17);
      *(undefined4 *)((int)param_1 + (param_3 - 4)) = uVar5;
    }
  }
  else {
    if (param_3 < 0x40) {
      uVar5 = param_2[1];
      uVar6 = param_2[2];
      uVar7 = param_2[3];
      uVar16 = param_3 >> 1 & 0x10;
      iVar17 = (param_3 - 0x10) - uVar16;
      puVar1 = (undefined4 *)((int)param_2 + uVar16);
      uVar8 = *puVar1;
      uVar9 = puVar1[1];
      uVar10 = puVar1[2];
      uVar11 = puVar1[3];
      puVar1 = (undefined4 *)((int)param_2 + iVar17);
      uVar12 = *puVar1;
      uVar13 = puVar1[1];
      uVar14 = puVar1[2];
      uVar15 = puVar1[3];
      *param_1 = *param_2;
      param_1[1] = uVar5;
      param_1[2] = uVar6;
      param_1[3] = uVar7;
      puVar1 = (undefined4 *)((int)param_1 + uVar16);
      *puVar1 = uVar8;
      puVar1[1] = uVar9;
      puVar1[2] = uVar10;
      puVar1[3] = uVar11;
      puVar1 = (undefined4 *)((int)param_1 + iVar17);
      *puVar1 = uVar12;
      puVar1[1] = uVar13;
      puVar1[2] = uVar14;
      puVar1[3] = uVar15;
    }
    else {
      uVar5 = param_2[1];
      uVar6 = param_2[2];
      uVar7 = param_2[3];
      iVar17 = 0x10 - ((uint)param_2 & 0xf);
      uVar16 = param_3 - iVar17 >> 4;
      *param_1 = *param_2;
      param_1[1] = uVar5;
      param_1[2] = uVar6;
      param_1[3] = uVar7;
      do {
        puVar1 = (undefined4 *)((int)param_2 + iVar17);
        uVar5 = puVar1[1];
        uVar6 = puVar1[2];
        uVar7 = puVar1[3];
        puVar2 = (undefined4 *)((int)param_1 + iVar17);
        *puVar2 = *puVar1;
        puVar2[1] = uVar5;
        puVar2[2] = uVar6;
        puVar2[3] = uVar7;
        iVar17 = iVar17 + 0x10;
        uVar16 = uVar16 - 1;
      } while (uVar16 != 0);
    }
    puVar1 = (undefined4 *)((int)param_2 + (param_3 - 0x10));
    uVar5 = puVar1[1];
    uVar6 = puVar1[2];
    uVar7 = puVar1[3];
    puVar2 = (undefined4 *)((int)param_1 + (param_3 - 0x10));
    *puVar2 = *puVar1;
    puVar2[1] = uVar5;
    puVar2[2] = uVar6;
    puVar2[3] = uVar7;
  }
  return;
}

