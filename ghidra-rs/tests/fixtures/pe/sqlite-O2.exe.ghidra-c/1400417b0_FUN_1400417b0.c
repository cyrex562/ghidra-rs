
void FUN_1400417b0(longlong param_1,uint param_2,byte *param_3,longlong param_4)

{
  byte bVar1;
  byte bVar2;
  undefined8 uVar3;
  byte *pbVar4;
  uint uVar5;
  uint uVar6;
  ulonglong uVar7;
  ulonglong *puVar8;
  uint uVar9;
  ushort uVar10;
  uint uVar11;
  ulonglong local_50;
  uint local_44;
  
  puVar8 = *(ulonglong **)(param_4 + 8);
  *(undefined1 *)(param_4 + 0x12) = 0;
  bVar1 = *param_3;
  uVar6 = (uint)bVar1;
  uVar7 = 1;
  local_44 = param_2;
  if ((char)bVar1 < '\0') {
    bVar2 = param_3[1];
    if ((char)bVar2 < '\0') {
      if ((char)param_3[2] < 0) {
        uVar7 = FUN_140029720(param_3,&local_50);
        uVar6 = -(uint)(local_50 >> 0x20 != 0) | (uint)local_50;
        uVar7 = uVar7 & 0xff;
      }
      else {
        uVar6 = (bVar2 & 0x7f) << 7 | (bVar1 & 0x7f) << 0xe | (int)(char)param_3[2];
        uVar7 = 3;
      }
    }
    else {
      uVar6 = (bVar1 & 0x7f) << 7 | (uint)bVar2;
      uVar7 = 2;
    }
  }
  uVar10 = 0;
  uVar11 = uVar6;
  do {
    if ((uVar6 <= (uint)uVar7) || (local_44 < uVar11)) break;
    uVar5 = (uint)param_3[uVar7];
    uVar9 = 1;
    if ((char)param_3[uVar7] < '\0') {
      pbVar4 = param_3 + uVar7;
      bVar1 = pbVar4[1];
      if ((char)bVar1 < '\0') {
        if ((char)pbVar4[2] < 0) {
          uVar3 = FUN_140029720(pbVar4,&local_50);
          uVar5 = -(uint)(local_50 >> 0x20 != 0) | (uint)local_50;
          uVar9 = (uint)uVar3 & 0xff;
        }
        else {
          uVar5 = (bVar1 & 0x7f) << 7 | (uVar5 & 0x7f) << 0xe | (int)(char)pbVar4[2];
          uVar9 = 3;
        }
      }
      else {
        uVar5 = (uVar5 & 0x7f) << 7 | (uint)bVar1;
        uVar9 = 2;
      }
    }
    uVar7 = (ulonglong)((uint)uVar7 + uVar9);
    *(undefined1 *)((longlong)puVar8 + 10) = *(undefined1 *)(param_1 + 4);
    puVar8[5] = *(ulonglong *)(param_1 + 0x10);
    *(undefined4 *)(puVar8 + 4) = 0;
    puVar8[2] = 0;
    uVar5 = FUN_140040010(param_3 + uVar11,uVar5,puVar8);
    uVar11 = uVar11 + uVar5;
    puVar8 = puVar8 + 7;
    uVar10 = uVar10 + 1;
  } while (uVar10 < *(ushort *)(param_4 + 0x10));
  if (uVar10 != 0 && local_44 < uVar11) {
    if ((*(byte *)((longlong)puVar8 + -0x2f) & 0x24) == 0) {
      *(undefined2 *)(puVar8 + -6) = 1;
    }
    else {
      FUN_140032c20((longlong *)(puVar8 + -7));
    }
  }
  *(ushort *)(param_4 + 0x10) = uVar10;
  return;
}

