
uint FUN_140054070(longlong *param_1,undefined8 *param_2,undefined8 param_3,byte *param_4,
                  undefined8 *param_5,undefined8 *param_6)

{
  byte bVar1;
  uint uVar2;
  char *pcVar3;
  undefined8 *puVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  longlong *plVar7;
  byte *pbVar8;
  char cVar9;
  longlong *plVar10;
  longlong lVar11;
  undefined6 local_128;
  undefined2 uStack_122;
  undefined6 uStack_120;
  longlong local_60;
  undefined6 *local_58;
  uint local_50;
  int local_4c;
  uint uStack_48;
  ushort local_44;
  
  local_58 = &local_128;
  local_60 = 0;
  local_50 = 200;
  local_44 = 0;
  local_4c = 0;
  uStack_48 = 0xe;
  local_128 = 0x455441455243;
  uStack_122 = 0x5420;
  uStack_120 = 0x7820454c4241;
  if (*(char *)((longlong)param_2 + 0xb) == '\0') {
    plVar10 = (longlong *)*param_2;
    FUN_1400058e0();
    lVar11 = 1;
  }
  else {
    bVar1 = *(byte *)((longlong)param_2 + 10);
    param_4 = (&PTR_DAT_140100f00)[bVar1];
    plVar10 = (longlong *)0x28;
    FUN_1400058e0();
    lVar11 = 1;
    if (1 < *(byte *)((longlong)param_2 + 0xb)) {
      lVar11 = 1;
      do {
        param_4 = (&PTR_DAT_140100f00)[lVar11 + (ulonglong)bVar1];
        plVar10 = (longlong *)0x2c;
        FUN_1400058e0();
        lVar11 = lVar11 + 1;
      } while ((uint)lVar11 < (uint)*(byte *)((longlong)param_2 + 0xb));
    }
  }
  bVar1 = *(byte *)((longlong)param_2 + 9);
  if ((bVar1 & 0x20) == 0) {
    cVar9 = '\0';
  }
  else {
    if (uStack_48 + 0xb < local_50) {
      *(undefined8 *)((longlong)local_58 + (ulonglong)uStack_48) = 0x444948206772612c;
      *(undefined4 *)((longlong)local_58 + (ulonglong)uStack_48 + 7) = 0x4e454444;
      uStack_48 = uStack_48 + 0xb;
    }
    else {
      plVar10 = (longlong *)0xb;
      FUN_140005af0(&local_60,(undefined8 *)",arg HIDDEN",0xb);
    }
    bVar1 = *(byte *)((longlong)param_2 + 9);
    cVar9 = '\x01';
  }
  if (0x3f < bVar1) {
    if (uStack_48 + 0xe < local_50) {
      *(undefined8 *)((longlong)local_58 + (ulonglong)uStack_48 + 6) = 0x4e45444449482061;
      *(undefined8 *)((longlong)local_58 + (ulonglong)uStack_48) = 0x20616d656863732c;
      uStack_48 = uStack_48 + 0xe;
    }
    else {
      plVar10 = (longlong *)0xe;
      FUN_140005af0(&local_60,(undefined8 *)",schema HIDDEN",0xe);
    }
    cVar9 = cVar9 + '\x01';
  }
  if (uStack_48 + 1 < local_50) {
    *(undefined1 *)((longlong)local_58 + (ulonglong)uStack_48) = 0x29;
    uStack_48 = uStack_48 + 1;
  }
  else {
    plVar10 = (longlong *)0x1;
    FUN_140005af0(&local_60,(undefined8 *)&DAT_1400fe95d,1);
  }
  if (((local_58 != (undefined6 *)0x0) &&
      (*(undefined1 *)((longlong)local_58 + (ulonglong)uStack_48) = 0, local_4c != 0)) &&
     ((local_44 & 0x400) == 0)) {
    FUN_14001d270(&local_60);
  }
  pbVar8 = (byte *)&local_128;
  plVar7 = param_1;
  uVar2 = FUN_140014df0(param_1,pbVar8,plVar10,param_4);
  if (uVar2 == 0) {
    uVar5 = FUN_1400020d0(plVar7,pbVar8,plVar10,(longlong)param_4);
    uVar2 = 7;
    if ((int)uVar5 == 0) {
      puVar6 = (undefined8 *)FUN_140002c10(0x30);
      puVar4 = (undefined8 *)0x0;
      if (puVar6 == (undefined8 *)0x0) {
        uVar2 = 7;
      }
      else {
        puVar6[4] = 0;
        puVar6[5] = 0;
        puVar6[2] = 0;
        puVar6[3] = 0;
        *puVar6 = 0;
        puVar6[1] = 0;
        puVar6[4] = param_2;
        puVar6[3] = param_1;
        *(char *)((longlong)puVar6 + 0x29) = (char)lVar11;
        *(char *)(puVar6 + 5) = cVar9;
        uVar2 = 0;
        puVar4 = puVar6;
      }
      goto LAB_1400542e1;
    }
  }
  else {
    pcVar3 = FUN_140013c40((longlong)param_1,pbVar8,plVar10,param_4);
    puVar4 = FUN_140005e30((undefined1 (*) [16])&DAT_1400fd3c2,(double)pcVar3,plVar10,
                           (longlong)param_4);
    *param_6 = puVar4;
  }
  puVar4 = (undefined8 *)0x0;
LAB_1400542e1:
  *param_5 = puVar4;
  return uVar2;
}

