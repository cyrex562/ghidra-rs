
ulonglong FUN_14002f4c0(char *param_1,uint param_2,uint param_3,char param_4)

{
  ushort uVar1;
  uint uVar2;
  ulonglong uVar3;
  undefined8 uVar4;
  ulonglong uVar5;
  uint *puVar6;
  ulonglong uVar7;
  undefined1 local_60 [16];
  uint local_50;
  ushort local_4c;
  ushort local_4a;
  uint local_48;
  uint local_44;
  
  if (param_4 == '\x04') {
    uVar2 = **(uint **)(param_1 + 0x50);
    if ((uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18) == param_2
       ) {
      **(uint **)(param_1 + 0x50) =
           param_3 >> 0x18 | (param_3 & 0xff0000) >> 8 | (param_3 & 0xff00) << 8 | param_3 << 0x18;
      return 0;
    }
    uVar4 = 0x10e57;
  }
  else {
    local_44 = param_3;
    if (*param_1 == '\0') {
      uVar5 = FUN_140028e20(param_1);
      if ((int)uVar5 != 0) {
        return uVar5 & 0xffffffff;
      }
    }
    uVar1 = *(ushort *)(param_1 + 0x18);
    uVar5 = 0;
    uVar2 = (uint)uVar1;
    if (uVar1 == 0) {
LAB_14002f60a:
      if ((uint)uVar5 != uVar2) {
        return 0;
      }
    }
    else {
      local_48 = (uint)uVar1;
      uVar3 = (ulonglong)local_48;
      uVar5 = 0;
      do {
        puVar6 = (uint *)((ulonglong)
                          (CONCAT11(*(undefined1 *)(*(longlong *)(param_1 + 0x60) + uVar5 * 2),
                                    *(undefined1 *)(*(longlong *)(param_1 + 0x60) + 1 + uVar5 * 2))
                          & *(ushort *)(param_1 + 0x1a)) + *(longlong *)(param_1 + 0x50));
        if (param_4 == '\x03') {
          (**(code **)(param_1 + 0x80))(param_1,puVar6,local_60);
          if (local_4c < local_50) {
            uVar7 = (longlong)puVar6 + (ulonglong)local_4a;
            if ((ulonglong)*(uint *)(*(longlong *)(param_1 + 0x48) + 0x38) +
                *(longlong *)(param_1 + 0x50) < uVar7) {
              uVar4 = 0x10e6a;
              goto LAB_14002f660;
            }
            uVar2 = *(uint *)(uVar7 - 4);
            if (param_2 ==
                (uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18)) {
              *(uint *)(uVar7 - 4) =
                   local_44 >> 0x18 | (local_44 & 0xff0000) >> 8 | (local_44 & 0xff00) << 8 |
                   local_44 << 0x18;
              return 0;
            }
          }
        }
        else {
          uVar2 = *puVar6;
          if ((uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18) ==
              param_2) {
            *puVar6 = local_44 >> 0x18 | (local_44 & 0xff0000) >> 8 | (local_44 & 0xff00) << 8 |
                      local_44 << 0x18;
            uVar2 = local_48;
            goto LAB_14002f60a;
          }
        }
        uVar5 = uVar5 + 1;
      } while (uVar3 != uVar5);
    }
    if (param_4 == '\x05') {
      uVar2 = *(uint *)(*(longlong *)(param_1 + 0x50) + 8 + (ulonglong)(byte)param_1[9]);
      if ((uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18) ==
          param_2) {
        *(uint *)(*(longlong *)(param_1 + 0x50) + 8 + (ulonglong)(byte)param_1[9]) =
             local_44 >> 0x18 | (local_44 & 0xff0000) >> 8 | (local_44 & 0xff00) << 8 |
             local_44 << 0x18;
        return 0;
      }
    }
    uVar4 = 0x10e7c;
  }
LAB_14002f660:
  FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,uVar4);
  return 0xb;
}

