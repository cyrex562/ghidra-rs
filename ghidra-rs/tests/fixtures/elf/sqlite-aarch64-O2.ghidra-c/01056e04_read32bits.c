
void read32bits(long *param_1,undefined8 param_2,uint *param_3)

{
  uint uVar1;
  int iVar2;
  uint local_4;
  
  iVar2 = (**(code **)(*param_1 + 0x10))((int)param_1,&local_4,4,param_2);
  if (iVar2 == 0) {
    uVar1 = (local_4 & 0xff00ff00) >> 8 | (local_4 & 0xff00ff) << 8;
    *param_3 = uVar1 >> 0x10 | uVar1 << 0x10;
  }
  return;
}

