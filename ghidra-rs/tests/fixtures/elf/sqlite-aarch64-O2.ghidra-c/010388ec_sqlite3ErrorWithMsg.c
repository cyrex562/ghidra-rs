
void sqlite3ErrorWithMsg(long *param_1,uint param_2,long param_3,undefined8 param_4,
                        undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  undefined4 uVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  code *pcVar4;
  undefined1 auStack_a0 [8];
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined1 *local_70;
  undefined1 **ppuStack_68;
  undefined1 *puStack_60;
  undefined8 uStack_58;
  
  *(uint *)(param_1 + 10) = param_2;
  local_98 = param_4;
  uStack_90 = param_5;
  local_88 = param_6;
  uStack_80 = param_7;
  local_78 = param_8;
  if ((param_2 != 0xc0a) && ((param_2 & 0xfb) == 10)) {
    pcVar4 = *(code **)(*param_1 + 0x80);
    if (pcVar4 == (code *)0x0) {
      uVar1 = 0;
    }
    else {
      uVar1 = (*pcVar4)(*param_1,0,0);
    }
    *(undefined4 *)(param_1 + 0xb) = uVar1;
  }
  if (param_3 == 0) {
    *(uint *)(param_1 + 10) = param_2;
    if ((param_2 != 0) || (param_1[0x31] != 0)) {
      sqlite3ErrorFinish(param_1);
      return;
    }
  }
  else {
    if (param_1[0x31] == 0) {
      puVar2 = (undefined8 *)sqlite3DbMallocRawNN(param_1,0x38);
      if (puVar2 == (undefined8 *)0x0) {
        param_1[0x31] = 0;
        return;
      }
      puVar2[1] = 0;
      *puVar2 = 0;
      puVar2[3] = 0;
      puVar2[2] = 0;
      puVar2[5] = 0;
      puVar2[4] = 0;
      *(undefined2 *)(puVar2 + 1) = 1;
      puVar2[5] = param_1;
      puVar2[6] = 0;
      param_1[0x31] = (long)puVar2;
    }
    ppuStack_68 = &local_70;
    puStack_60 = auStack_a0;
    uStack_58 = 0xffffff80ffffffd8;
    local_70 = (undefined1 *)register0x00000008;
    uVar3 = sqlite3VMPrintf(param_1,param_3,&local_70);
    if (param_1[0x31] != 0) {
      sqlite3VdbeMemSetStr(param_1[0x31],uVar3,0xffffffffffffffff,1,sqlite3OomFault);
    }
  }
  return;
}

