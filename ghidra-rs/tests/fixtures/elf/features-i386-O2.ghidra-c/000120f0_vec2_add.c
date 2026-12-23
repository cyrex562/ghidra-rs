
void vec2_add(undefined8 *param_1,undefined8 param_2,undefined8 param_3)

{
  *param_1 = CONCAT44((float)((ulonglong)param_3 >> 0x20) + (float)((ulonglong)param_2 >> 0x20),
                      (float)param_3 + (float)param_2);
  return;
}

