
void FUN_1400749d0(ulonglong *param_1,byte *param_2)

{
  byte bVar1;
  byte bVar2;
  ulonglong uVar3;
  undefined8 *puVar4;
  
  uVar3 = *param_1;
  bVar1 = *(byte *)(uVar3 + 0x60);
  bVar2 = *(byte *)(uVar3 + 0xc5);
  puVar4 = (undefined8 *)FUN_14004dff0(uVar3,(ulonglong)bVar1,param_2,(uint)bVar2);
  if ((bVar2 == 0) && ((puVar4 == (undefined8 *)0x0 || (puVar4[3] == 0)))) {
    FUN_1400561a0(param_1,(ulonglong)bVar1,puVar4,param_2);
    return;
  }
  return;
}

