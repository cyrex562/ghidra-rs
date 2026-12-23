
int __cdecl shifts(int param_1,uint param_2,int param_3)

{
  byte bVar1;
  
  bVar1 = (byte)param_3;
  return (param_2 >> (bVar1 & 0x1f)) + param_1 * 8 + (param_1 >> (bVar1 & 0x1f)) +
         (param_2 << (bVar1 & 7));
}

