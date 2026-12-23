
ulonglong FUN_14002f130(char *param_1)

{
  char cVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  longlong *plVar5;
  ulonglong uVar6;
  uint *puVar7;
  undefined1 local_60 [16];
  uint local_50;
  ushort local_4c;
  ushort local_4a;
  uint local_44;
  
  plVar5 = *(longlong **)(param_1 + 0x48);
  uVar3 = *(uint *)(param_1 + 4);
  if (*param_1 == '\0') {
    uVar6 = FUN_140028e20(param_1);
    local_44 = (uint)uVar6;
    if (local_44 != 0) {
      return uVar6;
    }
  }
  else {
    local_44 = 0;
  }
  uVar2 = *(ushort *)(param_1 + 0x18);
  if ((ulonglong)uVar2 != 0) {
    uVar6 = 0;
    do {
      puVar7 = (uint *)((ulonglong)
                        (CONCAT11(*(undefined1 *)(*(longlong *)(param_1 + 0x60) + uVar6 * 2),
                                  *(undefined1 *)(*(longlong *)(param_1 + 0x60) + 1 + uVar6 * 2)) &
                        *(ushort *)(param_1 + 0x1a)) + *(longlong *)(param_1 + 0x50));
      if (local_44 == 0) {
        (**(code **)(param_1 + 0x80))(param_1,puVar7,local_60);
        if (local_50 <= local_4c) goto LAB_14002f210;
        if ((puVar7 <= *(uint **)(param_1 + 0x58)) &&
           (*(uint **)(param_1 + 0x58) < (uint *)((ulonglong)local_4c + (longlong)puVar7))) {
          FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                        0x105a9);
          local_44 = 0xb;
          goto LAB_14002f210;
        }
        uVar4 = *(uint *)((longlong)puVar7 + ((ulonglong)local_4a - 4));
        FUN_14002f2c0(*(longlong **)(param_1 + 0x48),
                      uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 |
                      uVar4 << 0x18,'\x03',*(uint *)(param_1 + 4),&local_44);
        cVar1 = param_1[8];
      }
      else {
LAB_14002f210:
        cVar1 = param_1[8];
      }
      if (cVar1 == '\0') {
        uVar4 = *puVar7;
        FUN_14002f2c0(plVar5,uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 |
                             uVar4 << 0x18,'\x05',uVar3,&local_44);
      }
      uVar6 = uVar6 + 1;
    } while (uVar2 != uVar6);
  }
  if (param_1[8] == '\0') {
    uVar4 = *(uint *)(*(longlong *)(param_1 + 0x50) + 8 + (ulonglong)(byte)param_1[9]);
    FUN_14002f2c0(plVar5,uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 |
                         uVar4 << 0x18,'\x05',uVar3,&local_44);
  }
  return (ulonglong)local_44;
}

