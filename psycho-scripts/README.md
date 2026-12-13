# Psycho Scripts

Place Script Runner text files in `Data/NVSE/plugins/scripts/`. The local
installer copies those files into the `psycho-scripts` MO2 mod. GitHub releases
include a separate archive when the project contains scripts.

Scripts for optional content should resolve forms by plugin name and local
FormID and exit when the required plugin or forms are absent. Each fix needs
a trigger that distinguishes the defect from valid gameplay.
