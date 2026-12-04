
longlong FUN_140043160(longlong param_1,undefined8 *param_2,byte *param_3,undefined8 param_4)

{
  byte bVar1;
  longlong *plVar2;
  longlong *plVar3;
  undefined8 uVar4;
  longlong lVar5;
  undefined8 *puVar6;
  byte *pbVar7;
  
  plVar2 = *(longlong **)(param_1 + 0x1330);
  lVar5 = plVar2[1];
  plVar3 = plVar2;
  if (lVar5 - 0xfb0U < 0xfffffffffffff010) {
    uVar4 = 0x1000;
    puVar6 = param_2;
    pbVar7 = param_3;
    plVar3 = malloc(0x1000);
    if (plVar3 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_140005b00(uVar4,puVar6,pbVar7,param_4);
    }
    *plVar3 = (longlong)plVar2;
    plVar3[1] = 0;
    *(longlong **)(param_1 + 0x1330) = plVar3;
    lVar5 = 0;
  }
  plVar3[1] = lVar5 + 0x40;
  uVar4 = *param_2;
  bVar1 = *param_3;
  *(undefined1 *)((longlong)plVar3 + lVar5 + 0x18) = 0x3c;
  *(byte *)((longlong)plVar3 + lVar5 + 0x19) = bVar1 & 0x3f | 0x40;
  *(byte *)((longlong)plVar3 + lVar5 + 0x1a) = *(byte *)((longlong)plVar3 + lVar5 + 0x1a) & 0xf0 | 5
  ;
  *(undefined ***)((longlong)plVar3 + lVar5 + 0x10) = &PTR_FUN_140064e68;
  *(char **)((longlong)plVar3 + lVar5 + 0x20) = "noexcept ";
  *(undefined8 *)((longlong)plVar3 + lVar5 + 0x28) = 9;
  *(undefined8 *)((longlong)plVar3 + lVar5 + 0x30) = uVar4;
  puVar6 = (undefined8 *)((longlong)plVar3 + lVar5 + 0x38);
  *puVar6 = 0;
  puVar6[1] = 0;
  return (longlong)plVar3 + lVar5 + 0x10;
}

