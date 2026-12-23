
/* WARNING: Removing unreachable block (ram,0x00010800) */
/* WARNING: Removing unreachable block (ram,0x0001081c) */

undefined8 mul64(int param_1,uint param_2,int param_3,uint param_4)

{
  return CONCAT44((int)((ulonglong)param_4 * (ulonglong)param_2),
                  (int)((ulonglong)param_4 * (ulonglong)param_2 >> 0x20) + param_4 * param_1 +
                  param_3 * param_2);
}

