
void ptrmapPutOvflPtr(long param_1,long param_2,ulong param_3,int *param_4)

{
  uint uVar1;
  undefined1 auStack_48 [16];
  uint local_38;
  ushort local_34;
  ushort local_32;
  
  if (*param_4 != 0) {
    return;
  }
  (**(code **)(param_1 + 0x80))(param_1,param_3,auStack_48);
  if (local_34 < local_38) {
    if ((*(ulong *)(param_2 + 0x58) < param_3) || (param_3 + local_34 <= *(ulong *)(param_2 + 0x58))
       ) {
      uVar1 = *(uint *)(param_3 + local_32 + -4);
      uVar1 = (uVar1 & 0xff00ff00) >> 8 | (uVar1 & 0xff00ff) << 8;
      ptrmapPut(*(undefined8 *)(param_1 + 0x48),uVar1 >> 0x10 | uVar1 << 0x10,3,
                *(undefined4 *)(param_1 + 4),param_4);
    }
    else {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x105a9,&DAT_01004379);
      *param_4 = 0xb;
    }
  }
  return;
}

