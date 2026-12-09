
uint __thiscall FUN_00401640(void *this,uint param_1)

{
  undefined4 local_8;
  
  local_8._1_3_ = (undefined3)((uint)this >> 8);
  local_8 = CONCAT31(local_8._1_3_,(char)param_1) & 0xffffff07;
  local_8 = CONCAT31(local_8._1_3_,
                     (byte)local_8 | ((byte)(param_1 >> 3) & 1) << 3 | (char)(param_1 >> 4) << 4);
  local_8 = CONCAT22((short)(param_1 >> 8),(undefined2)local_8);
  return local_8;
}

