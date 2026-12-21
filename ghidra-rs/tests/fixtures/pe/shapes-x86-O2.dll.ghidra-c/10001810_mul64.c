
undefined8 __cdecl mul64(uint param_1,int param_2,uint param_3,int param_4)

{
                    /* 0x1810  25  mul64 */
  return CONCAT44((int)((ulonglong)param_3 * (ulonglong)param_1 >> 0x20) + param_3 * param_2 +
                  param_1 * param_4,(int)((ulonglong)param_3 * (ulonglong)param_1));
}

