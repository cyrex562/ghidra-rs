
int FUN_1002b5ca(uint param_1,uint param_2,uint param_3,uint param_4)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar3 = param_4 - (param_4 >> 1 & 0x55555555);
  uVar4 = (uVar3 & 0x33333333) + (uVar3 >> 2 & 0x33333333);
  uVar3 = param_3 - (param_3 >> 1 & 0x55555555);
  uVar2 = (uVar3 & 0x33333333) + (uVar3 >> 2 & 0x33333333);
  uVar3 = param_1 - (param_1 >> 1 & 0x55555555);
  uVar3 = (uVar3 & 0x33333333) + (uVar3 >> 2 & 0x33333333);
  uVar1 = param_2 - (param_2 >> 1 & 0x55555555);
  uVar1 = (uVar1 & 0x33333333) + (uVar1 >> 2 & 0x33333333);
  return ((uVar3 + (uVar3 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18) +
         ((uVar1 + (uVar1 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18) +
         ((uVar2 + (uVar2 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18) +
         ((uVar4 + (uVar4 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18);
}

