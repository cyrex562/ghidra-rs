
void FUN_1400c64e0(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  byte bVar1;
  uint uVar2;
  ulonglong uVar3;
  undefined8 *puVar4;
  ulonglong *puVar5;
  ulonglong uVar6;
  
  puVar5 = (ulonglong *)*param_3;
  if (((~(uint)puVar5[1] & 0x202) == 0) && (*(char *)((longlong)puVar5 + 10) == '\x01')) {
    uVar3 = puVar5[2];
  }
  else if (((uint)puVar5[1] & 1) == 0) {
    uVar3 = FUN_140033110(puVar5,1);
    puVar5 = (ulonglong *)*param_3;
  }
  else {
    uVar3 = 0;
  }
  uVar6 = puVar5[1];
  if (((uVar6 & 2) == 0) || (*(char *)((longlong)puVar5 + 10) != '\x01')) {
    if ((uVar6 & 0x10) == 0) {
      uVar2 = 0;
      if ((uVar6 & 1) == 0) {
        uVar2 = FUN_1400330e0(puVar5,1);
      }
    }
    else {
      uVar2 = *(uint *)((longlong)puVar5 + 0xc);
      if ((uVar6 & 0x4000) != 0) {
        uVar2 = uVar2 + (int)*puVar5;
      }
    }
  }
  else {
    uVar2 = *(uint *)((longlong)puVar5 + 0xc);
  }
  if (uVar3 == 0) {
    return;
  }
  puVar4 = (undefined8 *)FUN_1400c8710(param_1,(longlong)(int)uVar2 + 1);
  if (puVar4 == (undefined8 *)0x0) {
    return;
  }
  if (0 < (int)uVar2) {
    if (uVar2 == 1) {
      uVar6 = 0;
    }
    else {
      uVar6 = 0;
      do {
        *(byte *)((longlong)puVar4 + uVar6) =
             (~(&DAT_1400fd560)[*(byte *)(uVar3 + uVar6)] | 0xdf) & *(byte *)(uVar3 + uVar6);
        bVar1 = *(byte *)(uVar3 + 1 + uVar6);
        *(byte *)((longlong)puVar4 + uVar6 + 1) = (~(&DAT_1400fd560)[bVar1] | 0xdf) & bVar1;
        uVar6 = uVar6 + 2;
      } while ((uVar2 & 0x7ffffffe) != uVar6);
      if ((uVar2 & 1) == 0) goto LAB_1400c660e;
    }
    *(byte *)((longlong)puVar4 + uVar6) =
         (~(&DAT_1400fd560)[*(byte *)(uVar3 + uVar6)] | 0xdf) & *(byte *)(uVar3 + uVar6);
  }
LAB_1400c660e:
  FUN_14000d700(param_1,puVar4,uVar2,'\x01',FUN_140002d50);
  return;
}

