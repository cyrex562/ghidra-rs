
undefined8
FUN_140019d70(longlong *param_1,byte *param_2,byte param_3,undefined8 param_4,undefined8 param_5,
             undefined8 param_6)

{
  byte bVar1;
  uint uVar2;
  uint *puVar3;
  byte *pbVar4;
  undefined8 uVar5;
  uint uVar6;
  byte bVar7;
  uint *puVar8;
  longlong lVar9;
  longlong lVar10;
  
  uVar6 = 2;
  if ((param_3 - 4 & 0xfb) != 0) {
    uVar6 = (uint)param_3;
  }
  if (uVar6 - 4 < 0xfffffffd) {
    FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,0x2952c
                 );
    return 0x15;
  }
  if (param_2 == (byte *)0x0) {
    lVar10 = param_1[2];
  }
  else {
    puVar8 = (uint *)(param_1 + 0x4d);
    if (param_1[0x4f] == 0) {
      puVar3 = (uint *)((longlong)param_1 + 0x26c);
    }
    else {
      bVar7 = *param_2;
      if (bVar7 == 0) {
        uVar2 = 0;
      }
      else {
        uVar2 = 0;
        pbVar4 = param_2;
        do {
          pbVar4 = pbVar4 + 1;
          uVar2 = ((byte)(&DAT_1400fd2b0)[bVar7] + uVar2) * -0x61c8864f;
          bVar7 = *pbVar4;
        } while (bVar7 != 0);
      }
      puVar8 = (uint *)(param_1[0x4f] + ((ulonglong)uVar2 % (ulonglong)*puVar8) * 0x10);
      puVar3 = puVar8;
    }
    uVar2 = *puVar3;
    puVar3 = (uint *)&DAT_14011eb38;
    if (uVar2 != 0) {
      puVar8 = puVar8 + 2;
LAB_140019e77:
      puVar8 = *(uint **)puVar8;
      uVar2 = uVar2 - 1;
      lVar10 = 0;
      do {
        bVar7 = *(byte *)(*(longlong *)(puVar8 + 6) + lVar10);
        if (bVar7 == param_2[lVar10]) {
          if ((ulonglong)bVar7 == 0) {
            puVar3 = puVar8;
            break;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar7] != (&DAT_1400fd2b0)[param_2[lVar10]]) goto LAB_140019eb5;
        lVar10 = lVar10 + 1;
      } while( true );
    }
LAB_140019ebe:
    if (*(longlong *)(puVar3 + 4) == 0) goto LAB_14001a0c5;
    lVar10 = *(longlong *)(puVar3 + 4) + (ulonglong)uVar6 * 0x28 + -0x28;
  }
  if ((lVar10 == 0) || (*(longlong *)(lVar10 + 0x18) == 0)) goto LAB_14001a0c5;
  if ((int)param_1[0x1b] != 0) {
    FUN_14000a390(param_1,5,0x1401088c9);
    return 5;
  }
  for (lVar9 = param_1[1]; lVar9 != 0; lVar9 = *(longlong *)(lVar9 + 0x10)) {
    *(uint *)(lVar9 + 0xd0) = *(uint *)(lVar9 + 0xd0) & 0xfffffffc | 1;
  }
  bVar7 = *(byte *)(lVar10 + 8);
  if (uVar6 != (bVar7 & 0xfffffff7)) goto LAB_14001a0c5;
  puVar8 = (uint *)(param_1 + 0x4d);
  if (param_1[0x4f] == 0) {
    puVar3 = (uint *)((longlong)param_1 + 0x26c);
  }
  else {
    bVar1 = *param_2;
    if (bVar1 == 0) {
      uVar2 = 0;
    }
    else {
      uVar2 = 0;
      pbVar4 = param_2;
      do {
        pbVar4 = pbVar4 + 1;
        uVar2 = ((byte)(&DAT_1400fd2b0)[bVar1] + uVar2) * -0x61c8864f;
        bVar1 = *pbVar4;
      } while (bVar1 != 0);
    }
    puVar8 = (uint *)(param_1[0x4f] + ((ulonglong)uVar2 % (ulonglong)*puVar8) * 0x10);
    puVar3 = puVar8;
  }
  uVar2 = *puVar3;
  puVar3 = (uint *)&DAT_14011eb38;
  if (uVar2 != 0) {
    puVar3 = puVar8 + 2;
LAB_140019fd5:
    puVar3 = *(uint **)puVar3;
    uVar2 = uVar2 - 1;
    lVar9 = 0;
    do {
      bVar1 = *(byte *)(*(longlong *)(puVar3 + 6) + lVar9);
      if (bVar1 == param_2[lVar9]) {
        if ((ulonglong)bVar1 == 0) break;
      }
      else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[param_2[lVar9]]) goto LAB_14001a016;
      lVar9 = lVar9 + 1;
    } while( true );
  }
LAB_14001a026:
  lVar9 = *(longlong *)(puVar3 + 4);
  if (*(byte *)(lVar9 + 8) == bVar7) {
    if (*(code **)(lVar9 + 0x20) != (code *)0x0) {
      (**(code **)(lVar9 + 0x20))(*(undefined8 *)(lVar9 + 0x10));
      bVar7 = *(byte *)(lVar10 + 8);
    }
    *(undefined8 *)(lVar9 + 0x18) = 0;
    if (*(byte *)(lVar9 + 0x30) == bVar7) goto LAB_14001a073;
LAB_14001a038:
    if (*(byte *)(lVar9 + 0x58) != bVar7) goto LAB_14001a0c5;
  }
  else {
    if (*(byte *)(lVar9 + 0x30) != bVar7) goto LAB_14001a038;
LAB_14001a073:
    if (*(code **)(lVar9 + 0x48) != (code *)0x0) {
      (**(code **)(lVar9 + 0x48))(*(undefined8 *)(lVar9 + 0x38));
      bVar7 = *(byte *)(lVar10 + 8);
    }
    *(undefined8 *)(lVar9 + 0x40) = 0;
    if (*(byte *)(lVar9 + 0x58) != bVar7) goto LAB_14001a0c5;
  }
  if (*(code **)(lVar9 + 0x70) != (code *)0x0) {
    (**(code **)(lVar9 + 0x70))(*(undefined8 *)(lVar9 + 0x60));
  }
  *(undefined8 *)(lVar9 + 0x68) = 0;
LAB_14001a0c5:
  lVar10 = FUN_14004dff0((longlong)param_1,(ulonglong)uVar6,param_2,1);
  if (lVar10 == 0) {
    uVar5 = 7;
  }
  else {
    *(undefined8 *)(lVar10 + 0x18) = param_5;
    *(undefined8 *)(lVar10 + 0x10) = param_4;
    *(undefined8 *)(lVar10 + 0x20) = param_6;
    *(byte *)(lVar10 + 8) = (byte)uVar6 | param_3 & 8;
    *(undefined4 *)(param_1 + 10) = 0;
    if (param_1[0x32] == 0) {
      uVar5 = 0;
    }
    else {
      uVar5 = 0;
      FUN_140020a40(param_1,0);
    }
  }
  return uVar5;
LAB_140019eb5:
  if (uVar2 == 0) goto LAB_140019ebe;
  goto LAB_140019e77;
LAB_14001a016:
  if (uVar2 == 0) goto code_r0x00014001a01a;
  goto LAB_140019fd5;
code_r0x00014001a01a:
  puVar3 = (uint *)&DAT_14011eb38;
  goto LAB_14001a026;
}

