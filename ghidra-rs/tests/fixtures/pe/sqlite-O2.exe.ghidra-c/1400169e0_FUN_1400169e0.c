
ulonglong FUN_1400169e0(undefined8 *param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  bool bVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong *puVar4;
  byte *pbVar5;
  undefined7 extraout_var;
  
  uVar3 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  if ((int)uVar3 != 0) {
    return uVar3;
  }
  puVar4 = (ulonglong *)FUN_140002c10(0x38);
  uVar2 = 7;
  if (puVar4 != (ulonglong *)0x0) {
    *puVar4 = 0;
    puVar4[1] = 0;
    puVar4[4] = 0;
    puVar4[5] = 0;
    puVar4[2] = 0;
    puVar4[3] = 0;
    puVar4[6] = 0;
    *(undefined2 *)(puVar4 + 1) = 1;
    FUN_14000d980((longlong *)puVar4,param_1,-1,'\x02',(undefined *)0x0);
    if (((~(uint)puVar4[1] & 0x202) == 0) && (*(char *)((longlong)puVar4 + 10) == '\x01')) {
      pbVar5 = (byte *)puVar4[2];
    }
    else {
      if (((uint)puVar4[1] & 1) != 0) {
        uVar2 = 7;
        goto LAB_140016a8f;
      }
      pbVar5 = (byte *)FUN_140033110(puVar4,1);
    }
    uVar2 = 7;
    if (pbVar5 != (byte *)0x0) {
      bVar1 = FUN_140015eb0(pbVar5);
      uVar2 = (uint)CONCAT71(extraout_var,bVar1);
    }
  }
LAB_140016a8f:
  FUN_14000d600((longlong *)puVar4);
  return (ulonglong)uVar2;
}

