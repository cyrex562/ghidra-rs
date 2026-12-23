
void FUN_10002f9c(uint param_1,uint param_2,int *param_3)

{
  code *pcVar1;
  uint uVar2;
  uint uVar3;
  
  uVar3 = param_2;
  if ((int)param_2 < 0) {
    uVar3 = -param_2;
  }
  if (uVar3 == 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)software_udf(0xf9,0x10002fd8);
    (*pcVar1)();
  }
  uVar2 = param_1;
  if ((int)param_1 < 0) {
    uVar2 = -param_1;
  }
  uVar2 = FUN_10002f0e(uVar3,uVar2);
  uVar3 = (int)(param_2 ^ param_1) >> 0x1f;
  *param_3 = param_1 - ((uVar2 ^ uVar3) - uVar3) * param_2;
  return;
}

