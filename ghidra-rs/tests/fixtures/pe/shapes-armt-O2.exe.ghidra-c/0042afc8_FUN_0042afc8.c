
undefined8 FUN_0042afc8(uint param_1,int param_2,uint param_3,int param_4)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar3 = (param_3 & 0xffff) * (param_1 & 0xffff);
  uVar1 = (param_1 >> 0x10) * (param_3 & 0xffff) + (uVar3 >> 0x10);
  uVar2 = (param_3 >> 0x10) * (param_1 & 0xffff) + (uVar1 & 0xffff);
  return CONCAT44((param_3 >> 0x10) * (param_1 >> 0x10) + param_4 * param_1 + param_2 * param_3 +
                  (uVar1 >> 0x10) + (uVar2 >> 0x10),uVar3 & 0xffff | uVar2 * 0x10000);
}

