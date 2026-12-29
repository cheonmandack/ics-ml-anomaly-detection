import psm
import time
import pandas as pd

def hardware_init():
    psm.start()

def update_inputs():
    data = pd.read_csv('/home/plc/control3.csv')
    value_IX0_0 = bool(int(data[data['address'] == '%IX0.0'].value.item()))

    psm.set_var('IX0.0', value_IX0_0)

def update_outputs():
    result = psm.get_var('QW0')
    valve = psm.get_var('QX0.0')

    print(f'valve={valve}, result={result}')

if __name__ == '__main__':
    hardware_init()
    while not psm.should_quit():
        update_inputs()
        update_outputs()
        time.sleep(0.1)
    psm.stop()
