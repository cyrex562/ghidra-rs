
longlong FUN_1400238b0(undefined8 param_1,undefined8 param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  uVar4 = (uint)param_2;
  uVar5 = (uint)((ulonglong)param_1 >> 0x10) & 0xffff;
  uVar2 = (uint)param_1 & 0xffff;
  uVar3 = (uVar4 & 0xffff) * uVar2;
  uVar1 = (uVar4 & 0xffff) * uVar5 + (uVar3 >> 0x10);
  uVar2 = (uVar4 >> 0x10) * uVar2 + (uVar1 & 0xffff);
  return CONCAT44((int)((ulonglong)param_1 >> 0x20) * uVar4 +
                  (int)((ulonglong)param_2 >> 0x20) * (uint)param_1,uVar3 & 0xffff | uVar2 * 0x10000
                 ) +
         ((ulonglong)((uVar4 >> 0x10) * uVar5 + (uVar1 >> 0x10) + (uVar2 >> 0x10)) << 0x20);
}

