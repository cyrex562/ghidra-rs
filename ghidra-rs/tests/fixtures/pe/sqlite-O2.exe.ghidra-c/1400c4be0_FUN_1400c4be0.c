
void FUN_1400c4be0(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  ulonglong *puVar1;
  byte *pbVar2;
  ulonglong uVar3;
  
  puVar1 = (ulonglong *)*param_3;
  if (puVar1 != (ulonglong *)0x0) {
    if (((~(uint)puVar1[1] & 0x202) == 0) && (*(char *)((longlong)puVar1 + 10) == '\x01')) {
      pbVar2 = (byte *)puVar1[2];
    }
    else {
      if (((uint)puVar1[1] & 1) != 0) {
        return;
      }
      pbVar2 = (byte *)FUN_140033110(puVar1,1);
    }
    if (pbVar2 != (byte *)0x0) {
      uVar3 = FUN_14001cc20(pbVar2);
      puVar1 = (ulonglong *)*param_1;
      if ((*(byte *)((longlong)puVar1 + 9) & 0x24) != 0) {
        FUN_140034420((longlong *)puVar1,uVar3 & 0xffffffff);
        return;
      }
      *puVar1 = uVar3 & 0xffffffff;
      *(undefined2 *)(puVar1 + 1) = 4;
    }
  }
  return;
}

