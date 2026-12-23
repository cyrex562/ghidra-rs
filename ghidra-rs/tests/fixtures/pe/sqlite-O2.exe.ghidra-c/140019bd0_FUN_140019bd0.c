
ulonglong FUN_140019bd0(undefined8 *param_1,longlong *param_2,longlong *param_3,longlong param_4)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong *puVar3;
  uint *puVar4;
  ulonglong uVar5;
  undefined8 *puVar6;
  
  *param_2 = 0;
  uVar2 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  if ((int)uVar2 != 0) {
    return uVar2;
  }
  puVar3 = (ulonglong *)FUN_140002c10(0x38);
  uVar2 = 7;
  if (puVar3 != (ulonglong *)0x0) {
    puVar6 = (undefined8 *)&DAT_1400fdc90;
    if (param_1 != (undefined8 *)0x0) {
      puVar6 = param_1;
    }
    *puVar3 = 0;
    puVar3[1] = 0;
    puVar3[4] = 0;
    puVar3[5] = 0;
    puVar3[2] = 0;
    puVar3[3] = 0;
    puVar3[6] = 0;
    *(undefined2 *)(puVar3 + 1) = 1;
    FUN_14000d980((longlong *)puVar3,puVar6,-1,'\x02',(undefined *)0x0);
    if (((~(uint)puVar3[1] & 0x202) == 0) && (*(char *)((longlong)puVar3 + 10) == '\x01')) {
      puVar4 = (uint *)puVar3[2];
    }
    else {
      if (((uint)puVar3[1] & 1) != 0) goto LAB_140019cc1;
      puVar4 = (uint *)FUN_140033110(puVar3,1);
    }
    if (puVar4 != (uint *)0x0) {
      uVar5 = FUN_1400195b0(puVar4,param_2,(undefined1 (*) [16])0x6,(uint *)0x0);
      uVar2 = uVar5 & 0xffffffff;
      if ((int)uVar5 == 0) {
        lVar1 = *(longlong *)(*(longlong *)(*param_2 + 0x20) + 0x18);
        if ((*(byte *)(lVar1 + 0x72) & 1) == 0) {
          *(undefined1 *)(*param_2 + 0x60) = 2;
          *(undefined1 *)(lVar1 + 0x71) = 2;
        }
        uVar2 = 0;
      }
    }
  }
LAB_140019cc1:
  FUN_14000d600((longlong *)puVar3);
  return uVar2 & 0xff;
}

